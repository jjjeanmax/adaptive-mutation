"""Exact actor-specific DEVELOPMENT epochs without widening frozen V3 limits.

The existing V3 transport and delegated mapping admit at most three peers.
Each component activates only the original QA leaf plus its current actor;
the shared DMZ service leaf remains an infrastructure identity. All keys stay
on their holder. Root supplies already verified public publication material,
actual old lifecycles and authenticated SSH connections. No stimulus is sent.
"""
from __future__ import annotations
import base64
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import shlex
import time
import uuid

from native_clock_channel_v4 import canonical, durable_write, require, sha
from native_development_collection_v4 import (ASSETS, _read_pinned, _validate_connections,
    NativeCollectionConfigV4, load_actual_native_sources, native_providers)

QA_DER = "e0d3aa3f86e4268d232526b55cd2602c9a6f66d5b33be09009955b93a3a86865"
SERVICE_DER = "51167f34dbb6fb27616474a3a9e29c4206b5e25be99b4b19fe5e85a78e0a9c19"
CA_SHA = "290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca"
ISSUER_SHA = "2a430dbc0528beb1447c35c6f585079a5e8c7c17d15b91d63cb2a6332448ec8d"


@dataclass(frozen=True)
class NativeActorScopeV4:
    actor_id: str
    principal: str
    certificate_DER_sha256: str
    certificate_PEM: bytes

    def validate(self):
        require(isinstance(self.actor_id, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", self.actor_id) and
                isinstance(self.principal, str) and re.fullmatch(r"u[0-9a-f]{24}", self.principal),
                "actual_opaque_native_actor_required")
        require(isinstance(self.certificate_DER_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", self.certificate_DER_sha256)
                and self.certificate_DER_sha256 not in (QA_DER, SERVICE_DER) and
                isinstance(self.certificate_PEM, bytes) and 0 < len(self.certificate_PEM) <= 16384 and
                self.certificate_PEM.count(b"-----BEGIN CERTIFICATE-----") == 1 and
                b"PRIVATE KEY" not in self.certificate_PEM, "new_public_native_leaf_required")
        import ssl
        require(sha(ssl.PEM_cert_to_DER_cert(self.certificate_PEM.decode("ascii"))) == self.certificate_DER_sha256,
                "actual_actor_leaf_DER_pin_changed")
        return self


REMOTE = r'''
import base64,hashlib,json,os,pathlib,ssl,stat,subprocess,sys,time,uuid
sys.dont_write_bytecode=True
CODE=pathlib.Path('/opt/lab02/native-state-sensor-v3');sys.path.insert(0,str(CODE))
import contract_v3 as c,producer_v3 as p,capture_v3 as cap
DEST=pathlib.Path(c.CONTEXT_ROOT);UID=62020
BUSINESS=('ssh.service','systemd-networkd.service','auditd.service','lab02-guest-boundary-verify.service','lab02-data-agent.service','lab02-data-agent-v2.service','lab02-api.service','lab02-api-v2.service','lab02-api-v3.service','lab02-db.service','lab02-ldap.service','lab02-dns.service','apache2.service','postgresql.service','slapd.service','bind9.service','nginx.service')
def need(ok,reason):
 if not ok:raise ValueError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canon(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
def command(args,raw=None):
 r=subprocess.run(args,input=raw,capture_output=True,timeout=15)
 need(r.returncode==0 and len(r.stdout)<=262144,'fixed_native_epoch_command_failed');return r.stdout
def unit(name):
 r=subprocess.run(['/usr/bin/systemctl','show',name,'--property=LoadState,ActiveState,SubState,MainPID,InvocationID,FragmentPath,DropInPaths,KillMode'],capture_output=True,timeout=15)
 need(len(r.stdout)<=65536,'bounded_unit_state_required');v=dict(line.split('=',1)for line in r.stdout.decode().splitlines())
 need(r.returncode==0 or(r.returncode==1 and v.get('LoadState')=='not-found'),'actual_unit_state_query_failed')
 return v
def protected_dir(path):
 need(path.resolve(strict=True)==path,'canonical_native_epoch_directory_required')
 for ancestor in(path,*path.parents):
  s=ancestor.lstat();need(not ancestor.is_symlink()and stat.S_ISDIR(s.st_mode)and s.st_uid==0 and not s.st_mode&0o022,'protected_native_epoch_ancestor_required')
def metadata(path):
 s=path.lstat();return [s.st_dev,s.st_ino,s.st_size,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_mtime_ns,s.st_ctime_ns]
def context_snapshot():
 protected_dir(DEST);d=DEST.lstat();need(d.st_gid==UID and stat.S_IMODE(d.st_mode)==0o750,'native_context_directory_custody')
 names={'enrollment.json','native-transport.json','signed-registry.json','issuer.pub'}|({'tls'}if ASSET=='DMZ'else set())
 need({p.name for p in DEST.iterdir()}==names,'closed_native_context_inventory_required')
 paths=[DEST/n for n in sorted(names-{'tls'})]
 if ASSET=='DMZ':
  protected_dir(DEST/'tls');need({p.name for p in(DEST/'tls').iterdir()}=={'active.crt','active.key'},'existing_service_leaf_closed_inventory_required')
  paths.extend((DEST/'tls/active.crt',DEST/'tls/active.key'))
 public={};metas={}
 for path in paths:
  s=path.lstat();need(not path.is_symlink()and stat.S_ISREG(s.st_mode)and s.st_nlink==1 and s.st_uid==0 and s.st_gid==UID and stat.S_IMODE(s.st_mode)==0o640,'native_context_file_custody')
  name=path.relative_to(DEST).as_posix();metas[name]=metadata(path)
  if name!='tls/active.key':public[name]=sha(c.trusted_file(path))
 return {'directory_identity':[d.st_dev,d.st_ino,d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode),d.st_mtime_ns],
         'public_files_sha256':public,'file_metadata':metas}
def business():return {name:unit(name)for name in BUSINESS}
def sync(path):
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def write(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o640)
 with os.fdopen(fd,'wb')as f:os.fchown(f.fileno(),0,UID);os.fchmod(f.fileno(),0o640);f.write(raw);f.flush();os.fsync(f.fileno())
def actual_source():
 state=unit(c.UNIT);need(state['ActiveState']=='active'and state['SubState']=='running','native_listener_not_active')
 pid=int(state['MainPID']);identity=c.process_identity(pid=pid)
 return {'asset_id':ASSET,'boot_id':BOOT,'producer_id':p.validate_enrollment(c.strict_json(c.trusted_file(p.CONFIG)))['producer_id'],
  'context_enrollment_raw_sha256':sha(c.trusted_file(p.CONFIG)),'source_sha256':cap.source_pins(),
  'listener_pid':pid,'listener_start_ticks':identity['start_ticks'],'invocation_id':state['InvocationID']}
def prepare():
 need(os.geteuid()==0 and pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOT,'native_epoch_actual_boot_required')
 need(cap.source_pins()==expected['source_sha256'],'frozen_native_sources_changed')
 for name,pin in expected['source_sha256'].items():
  path=pathlib.Path('/etc/systemd/system')/name if name.endswith('.service')else CODE/name
  need(sha(c.trusted_file(path))==pin,'source_or_installed_native_unit_changed')
 need(actual_source()==expected,'actual_native_old_lifecycle_changed')
 state=unit(c.UNIT);need(state['FragmentPath']=='/etc/systemd/system/'+c.UNIT and state['DropInPaths']==''and state['KillMode']=='control-group','owned_native_unit_scope_changed')
 capture=unit('lab02-native-capture-v3.service');need(capture['ActiveState']=='inactive'and capture['MainPID']=='0','reference_native_capture_must_stay_inactive')
 need(not command(['/usr/bin/ss','-Htn','state','established','( sport = :9443 or dport = :9443 )']).strip(),'native_client_connection_still_active')
 before=context_snapshot();old=p.validate_enrollment(c.strict_json(c.trusted_file(p.CONFIG)))
 need(old['asset_id']==ASSET and old['source_boot_id']==BOOT,'current_context_role_changed')
 transport=c.validate_config(c.strict_json(c.trusted_file(DEST/'native-transport.json')))
 registry_raw=base64.b64decode(request['signed_registry_base64'],validate=True);public=base64.b64decode(request['issuer_public_base64'],validate=True)
 need(sha(registry_raw)==request['registry_raw_sha256']and sha(public)==request['issuer_public_raw_sha256']and public==c.trusted_file(p.PUBLIC_KEY),'same_native_issuer_and_pinned_registry_required')
 authz=p.authz_module();registry=authz.verify_registry(registry_raw,public,expected_issuer=old['issuer_id'],expected_public_key_sha256=old['public_key_sha256'])
 now=time.time();need(now+60<request['activity_not_after_epoch'],'native_DEV_publication_horizon_insufficient')
 actor=request['actor'];leaf=base64.b64decode(actor['certificate_base64'],validate=True)
 need(sha(ssl.PEM_cert_to_DER_cert(leaf.decode('ascii')))==actor['certificate_DER_sha256'],'new_actor_leaf_pin_changed')
 need(sha(c.trusted_file('/etc/lab02-native/ca.crt'))==request['CA_raw_sha256'],'existing_native_CA_changed')
 for extra in((),('-attime',str(int(request['activity_not_after_epoch'])+1))):command(['/usr/bin/openssl','verify','-CAfile','/etc/lab02-native/ca.crt','-purpose','sslclient',*extra,'/dev/stdin'],leaf)
 for fp,principal,asset,operations in((request['QA_DER'],'qa_tr','DMZ',('open_session','inventory','remote_inventory','read_fixture')),
   (request['SERVICE_DER'],'dmz_svc_tr','INTERNAL',('open_session','inventory','read_fixture')),
   (actor['certificate_DER_sha256'],actor['principal'],'DMZ',('open_session','inventory','remote_inventory','read_fixture'))):
  for operation in operations:
   assessment=authz.assess_context(registry,peer_certificate_sha256=fp,asset_id=asset,operation=operation,server_epoch=now).to_dict();sc=assessment['source_context']
   need(assessment['status']=='known'and assessment['principal_id']==principal and all(sc[k]is True for k in('identity_verified','allowlisted','approved_ticket_active','scope_match','window_valid')),'exact_signed_native_actor_scope_required')
 if ASSET=='DMZ':
  service=c.trusted_file(DEST/'tls/active.crt');need(sha(ssl.PEM_cert_to_DER_cert(service.decode('ascii')))==request['SERVICE_DER'],'existing_service_leaf_changed')
  transport['allowed_peers']=[{'ip':'10.10.20.10','certificate_sha256':fp}for fp in(request['QA_DER'],actor['certificate_DER_sha256'])]
 else:need(transport['allowed_peers']==[{'ip':c.ASSETS['DMZ'],'certificate_sha256':request['SERVICE_DER']}],'existing_INTERNAL_service_peer_changed')
 c.validate_config(transport);raw=canon(transport)+b'\n'
 new={**old,'producer_id':request['new_producer_id'],'transport_sha256':sha(raw),
  'outgoing_credentials':[]if ASSET=='INTERNAL'else[{'peer_certificate_sha256':fp,'certificate_sha256':request['SERVICE_DER'],
   'certificate_path':str(DEST/'tls/active.crt'),'private_key_path':str(DEST/'tls/active.key')}for fp in(request['QA_DER'],actor['certificate_DER_sha256'])]}
 p.validate_enrollment(new)
 files={'enrollment.json':canon(new)+b'\n','native-transport.json':raw,'signed-registry.json':registry_raw,'issuer.pub':public}
 return before,business(),files
def run():
 old,protected,files=prepare()
 view={'asset_id':ASSET,'old_source':expected,'old_context':old,'protected_business':protected,
       'new_producer_id':request['new_producer_id'],'new_public_files':{name:sha(raw)for name,raw in files.items()}}
 if request['phase']=='preflight':return view
 need(request['phase']=='rotate'and view==request['expected_preflight'],'fresh_native_epoch_preimage_changed')
 archive=DEST.with_name(DEST.name+'.DEV-v4-'+request['new_producer_id']);need(not archive.exists()and not archive.is_symlink(),'new_native_context_archive_must_be_absent')
 original_public={name:c.trusted_file(DEST/name)for name in old['public_files_sha256']}
 key=c.trusted_file(DEST/'tls/active.key',secret=True)if ASSET=='DMZ'else None
 command(['/usr/bin/systemctl','stop',c.UNIT]);stopped=unit(c.UNIT);need(stopped['ActiveState']=='inactive'and stopped['MainPID']=='0','native_owned_stop_not_complete')
 need(context_snapshot()==old and business()==protected,'native_stop_altered_context_or_other_services')
 os.rename(DEST,archive);sync(DEST.parent)
 DEST.mkdir(mode=0o750);os.chown(DEST,0,UID);os.chmod(DEST,0o750)
 if ASSET=='DMZ':
  (DEST/'tls').mkdir(mode=0o750);os.chown(DEST/'tls',0,UID);os.chmod(DEST/'tls',0o750)
  files['tls/active.crt']=original_public['tls/active.crt'];files['tls/active.key']=key
 for name,raw in files.items():write(DEST/name,raw)
 if ASSET=='DMZ':sync(DEST/'tls')
 sync(DEST);sync(DEST.parent)
 for name,raw in files.items():need(c.trusted_file(DEST/name,secret=name.endswith('.key'))==raw,'native_new_context_readback_failed')
 for name,raw in original_public.items():need(c.trusted_file(archive/name)==raw,'old_native_archive_public_bytes_changed')
 for name,meta in old['file_metadata'].items():need(metadata(archive/name)==meta,'old_native_archive_file_identity_changed')
 need([*metadata(archive)[:2],*metadata(archive)[3:6],metadata(archive)[6]]==old['directory_identity'],'native_archive_directory_identity_changed')
 if ASSET=='DMZ':need(c.trusted_file(archive/'tls/active.key',secret=True)==key,'old_DMZ_service_key_changed')
 command(['/usr/bin/systemctl','start',c.UNIT])
 deadline=time.monotonic()+5;source=None
 while time.monotonic()<deadline:
  state=unit(c.UNIT)
  if state['ActiveState']=='active'and state['SubState']=='running':
   pid=int(state['MainPID']);argv=(pathlib.Path('/proc')/str(pid)/'cmdline').read_bytes().split(b'\0')
   if argv[:2]==[b'/usr/bin/python3',b'-B']and argv[2:4]==[str(CODE/'native_service_v3.py').encode(),b'serve']:
    source=actual_source();break
  time.sleep(.05)
 need(source is not None and source['producer_id']==request['new_producer_id'],'new_native_listener_not_ready_no_retry')
 need(business()==protected and cap.source_pins()==expected['source_sha256'],'native_rotation_changed_other_services_or_source')
 need(unit('lab02-native-capture-v3.service')['ActiveState']=='inactive','reference_capture_was_activated')
 return {'status':'exact_native_actor_epoch_active','asset_id':ASSET,'actual_source':source,
         'archive':str(archive),'old_context_and_key_preserved':True,'existing_service_key_stayed_local':True,
         'source_audit_network_business_code_or_TLS_keys_changed':False,'private_key_body_or_hash_exported':False}
try:
 request=json.load(sys.stdin);expected=request['expected_source'];ASSET=expected['asset_id'];BOOT=expected['boot_id']
 need(ASSET in('DMZ','INTERNAL'),'bounded_native_asset_required')
 print(json.dumps(run(),sort_keys=True),flush=True)
except BaseException as error:
 print(json.dumps({'status':'HOLD_native_epoch_partial_state_preserved_no_retry_or_rollback',
   'reason':str(error)if isinstance(error,ValueError)else'fixed_native_epoch_failure','error_type':type(error).__name__}),flush=True)
 raise SystemExit(21)
'''


def rotate_exact_actor(source_receipt_path, *, expected_source_sha256, actor,
        signed_registry_raw, expected_registry_sha256, issuer_public_raw,
        activity_not_after_epoch, connections, config, output_directory):
    """One reviewed source/context transition per component, never independence.

    The only executed shell program is fixed REMOTE. Source reads, fixed native
    unit stop/start and create-only context installation are its whole scope.
    Any unexpected partial state is retained and returned as HOLD without retry.
    """
    actor.validate(); config.validate(); native_providers()
    sources, _ = load_actual_native_sources(source_receipt_path, expected_source_sha256)
    _validate_connections(connections, config)
    require(isinstance(signed_registry_raw, bytes) and len(signed_registry_raw) <= 131072 and
            sha(signed_registry_raw) == expected_registry_sha256 and
            isinstance(issuer_public_raw, bytes) and sha(issuer_public_raw) == ISSUER_SHA,
            "pinned_public_native_registry_and_existing_issuer_required")
    require(type(activity_not_after_epoch) in (int, float) and time.time()+60 < activity_not_after_epoch,
            "fresh_prospective_native_scope_required")
    directory = Path(output_directory).resolve()
    require(not directory.exists() and directory.parent.is_dir(), "new_native_epoch_receipt_directory_required")
    directory.mkdir(mode=0o700)
    def save(name, value):
        durable_write(directory/name, canonical(value)+b"\n")
    requests = {asset:{"phase":"preflight", "expected_source":sources[asset],
        "new_producer_id":str(uuid.uuid4()), "registry_raw_sha256":expected_registry_sha256,
        "signed_registry_base64":base64.b64encode(signed_registry_raw).decode(),
        "issuer_public_raw_sha256":ISSUER_SHA, "issuer_public_base64":base64.b64encode(issuer_public_raw).decode(),
        "CA_raw_sha256":CA_SHA, "QA_DER":QA_DER, "SERVICE_DER":SERVICE_DER,
        "activity_not_after_epoch":activity_not_after_epoch,
        "actor":{"actor_id":actor.actor_id, "principal":actor.principal,
            "certificate_DER_sha256":actor.certificate_DER_sha256,
            "certificate_base64":base64.b64encode(actor.certificate_PEM).decode()}}
        for asset in ASSETS}
    save("reservation.json", {"kind":"prospective_exact_native_actor_epoch_V4", "actor_id":actor.actor_id,
        "principal":actor.principal, "actor_DER_sha256":actor.certificate_DER_sha256,
        "source_receipt_sha256":expected_source_sha256, "registry_raw_sha256":expected_registry_sha256,
        "remote_source_sha256":sha(REMOTE.encode()), "component_id":config.component_id,
        "same_shared_service_is_not_original_actor_identity":True})
    def run(asset, phase):
        request = requests[asset]; request["phase"] = phase
        incoming, stdout, stderr = connections[asset].exec_command(
            "sudo -n -- /usr/bin/python3 -B -c "+shlex.quote(REMOTE), timeout=80)
        channel = stdout.channel
        try:
            incoming.write(canonical(request).decode()); incoming.flush(); incoming.channel.shutdown_write()
            raw = channel.makefile("rb").readline(262145)
            durable_write(directory/(asset+"-"+phase+".raw"), raw)
            errors, code = stderr.read(8193), channel.recv_exit_status()
            save(asset+"-"+phase+"-receipt.json", {"exit_code":code, "raw_sha256":sha(raw),
                "stderr_bytes":len(errors), "stderr_sha256":sha(errors), "reference_received_epoch":time.time()})
            require(code == 0 and not errors and raw.endswith(b"\n") and len(raw) <= 262144,
                    "native_actor_epoch_failed_original_reply_retained")
            return json.loads(raw)
        finally:
            channel.close()
    result = {"kind":"native_actor_specific_epoch_V4", "status":"HOLD", "actual_expected_sources":{}}
    try:
        for asset in ASSETS:
            requests[asset]["expected_preflight"] = run(asset, "preflight")
        for asset in ASSETS:
            actual = run(asset, "rotate")
            require(actual["status"] == "exact_native_actor_epoch_active" and actual["old_context_and_key_preserved"],
                    "actual_native_epoch_not_verified")
            result["actual_expected_sources"][asset] = actual["actual_source"]
        result.update(status="both_native_listeners_ACTUAL_verified", schema_version=1,
            actor_id=actor.actor_id, component_id=config.component_id, registry_raw_sha256=expected_registry_sha256,
            native_context_activity_not_after_epoch=activity_not_after_epoch,
            reference_capture_unit_inactive=True, shared_service_not_counted_as_distinct_original_actor=True,
            old_contexts_journals_and_keys_preserved=True, HTTP_or_native_stimulus=False)
    except BaseException as error:
        result["failure"] = {"error_type":type(error).__name__, "reason":str(error) if isinstance(error, ValueError) else "native_epoch_failed"}
    save("result.json", result)
    return {"path":str(directory/"result.json"), "sha256":sha((directory/"result.json").read_bytes()), "result":result}
