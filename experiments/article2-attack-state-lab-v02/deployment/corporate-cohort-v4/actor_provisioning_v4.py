"""Portable DEV-only actor material backend. Import performs no operations.

Run host functions only through a separately reviewed authenticated management
operator after capacity acquisition ends. Passwords may transit that proxy in
RAM/stdin, never a C file/log. Native private keys are generated on USERS and
are never returned. Existing LDAP has no administrative rootDN: one explicit
offline add-only batch reuses the existing directory configuration unchanged.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path
try:import pwd
except ImportError:pwd=None  # Metadata/contract tests also run on Windows.
import re
import secrets
import shutil
import stat
import subprocess
import time
import uuid

MAX_EXPORT=16*1024*1024
SUFFIX='dc=lab,dc=test'
LDAP_CONFIG=Path('/etc/ldap/lab02/slapd.conf')
LDAP_MDB=Path('/var/lib/ldap/lab02')
LDAP_UNIT='lab02-ldap.service'
LDAP_BOUNDARY_DROPIN=Path('/etc/systemd/system/lab02-ldap.service.d/50-lab02-guest-boundary.conf')
LDAP_BOUNDARY_DROPIN_SHA256='dbc8961045b827fd0800590f96be2bf1fe53234c31336d17b35c45fba91c6a24'
ROLE_HOST={'USERS':'USERS-QA','INTERNAL':'INTERNAL'}
_UUID=re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')
_SHA=re.compile(r'[0-9a-f]{64}\Z')
class ProvisionError(ValueError):pass
def need(v,r):
 if not v:raise ProvisionError(r)
def sha(v):return hashlib.sha256(v).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def identifier(v):need(isinstance(v,str)and _UUID.fullmatch(v)and str(uuid.UUID(v))==v and uuid.UUID(v).int>0,'opaque_UUID_required');return v
def pin(v):need(isinstance(v,str)and _SHA.fullmatch(v),'independent_public_pin_required');return v
def meta(p):
 s=Path(p).lstat();return(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def protected(path,*,owner=0,directory=False,private=False,maximum=MAX_EXPORT):
 p=Path(path);need(p.is_absolute()and p.resolve(strict=True)==p,'canonical_material_path_required');s=p.lstat()
 need(not p.is_symlink()and s.st_uid==owner and not s.st_mode&0o022 and(stat.S_ISDIR(s.st_mode)if directory else stat.S_ISREG(s.st_mode)),'protected_material_custody_required')
 if not directory:need(s.st_nlink==1 and s.st_size<=maximum and(not private or stat.S_IMODE(s.st_mode)==0o600),'bounded_single_link_private_material_required')
 for a in p.parents:
  q=a.lstat();need(not a.is_symlink()and stat.S_ISDIR(q.st_mode)and q.st_uid in(0,owner)and not q.st_mode&0o022,'protected_material_ancestor_required')
 return p
def sync(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def new_file(path,raw,*,owner=0,group=0):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb')as f:f.write(raw);f.flush();os.fchown(f.fileno(),owner,group);os.fsync(f.fileno())
 sync(Path(path).parent)
def command(argv,*,data=None,limit=MAX_EXPORT,timeout=30,pass_fds=()):
 r=subprocess.run(argv,input=data,capture_output=True,timeout=timeout,pass_fds=pass_fds,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'})
 need(r.returncode==0 and len(r.stdout)<=limit,'fixed_local_material_operation_failed');return r.stdout
def host_guard(role,expected_boot):
 need(os.name=='posix'and os.geteuid()==0,'actual_Linux_root_required');identifier(expected_boot)
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==expected_boot,'actual_host_boot_changed')
 if role in ROLE_HOST:need(Path('/etc/hostname').read_text().strip()==ROLE_HOST[role],'actual_host_role_changed')
 else:need(role=='EVE'and Path('/opt/unetlab').is_dir(),'actual_EVE_signer_required')

def validate_request(request):
 fields={'schema_version','kind','partition','plan_id','plan_canonical_sha256','component_count','actors','source_boots','native_CA_public_sha256','LDAP_config_raw_sha256'}
 need(isinstance(request,dict)and set(request)==fields and type(request['schema_version'])is int and request['schema_version']==4 and request['kind']=='root_reserved_DEV12_actor_materials_v4'and request['partition']=='development'and request['component_count']==12,'closed_DEV12_material_request_required');identifier(request['plan_id']);pin(request['plan_canonical_sha256']);pin(request['native_CA_public_sha256']);pin(request['LDAP_config_raw_sha256'])
 need(set(request['source_boots'])=={'EVE','USERS','INTERNAL'},'three_actual_host_boots_required')
 for v in request['source_boots'].values():identifier(v)
 actors=request['actors'];need(isinstance(actors,list)and len(actors)==34,'DEV_requires_22_HTTP_and_12_native_actors');seen={k:set()for k in('actor_id','credential_root_id','principal','own_object_id')};components=set();channels={'HTTP':0,'native':0}
 for a in actors:
  need(isinstance(a,dict)and set(a)=={'actor_id','component_id','credential_root_id','principal','channel','approved_role','own_object_id'},'closed_actor_material_fields_required');identifier(a['actor_id']);identifier(a['component_id']);identifier(a['credential_root_id']);need(re.fullmatch('u[0-9a-f]{24}',a['principal'])is not None and a['approved_role']in('employee_like','QA_admin_like')and a['channel']in channels,'opaque_actor_and_counterbalanced_role_required');components.add(a['component_id']);channels[a['channel']]+=1
  for k in('actor_id','credential_root_id','principal'):need(a[k]not in seen[k],'original_material_reservation_reused');seen[k].add(a[k])
  if a['channel']=='HTTP':need(type(a['own_object_id'])is int and 1000000<=a['own_object_id']<900000000 and a['own_object_id']not in seen['own_object_id'],'distinct_owned_resource_required');seen['own_object_id'].add(a['own_object_id'])
  else:need(a['own_object_id']is None,'native_has_no_HTTP_resource')
 need(len(components)==12 and channels=={'HTTP':22,'native':12},'exact_DEV_actor_topology_required');return request

def request_from_plan(cohort,*,source_boots,native_CA_public_sha256,LDAP_config_raw_sha256):
 import cohort_plan_v4 as planner
 planner.validate_plan(cohort);actors=[]
 for c in cohort['components']:
  if c['partition']=='development':
   for a in c['actors']:actors.append({'actor_id':a['actor_id'],'component_id':c['component_id'],'credential_root_id':a['original_credential_root_id'],'principal':a['opaque_principal'],'channel':a['channel'],'approved_role':c['approved_role'],'own_object_id':a['own_object_id']})
 r={'schema_version':4,'kind':'root_reserved_DEV12_actor_materials_v4','partition':'development','plan_id':cohort['plan_id'],'plan_canonical_sha256':planner.sha(planner.canonical(cohort)),'component_count':12,'actors':actors,'source_boots':dict(source_boots),'native_CA_public_sha256':native_CA_public_sha256,'LDAP_config_raw_sha256':LDAP_config_raw_sha256};return validate_request(r)
def actor_root(a):
 base='/home/lab02/.config/lab02-corporate-cohort-v3'if a['channel']=='HTTP'else'/home/lab02/.config/lab02-corporate-cohort-v4'
 return Path(base)/a['actor_id']
def holder_prepare(request):
 validate_request(request);host_guard('USERS',request['source_boots']['USERS']);account=pwd.getpwnam('lab02');need((account.pw_uid,account.pw_gid)==(1000,1000),'actual_holder_UID_GID_required')
 for a in request['actors']:need(not actor_root(a).exists()and not actor_root(a).is_symlink(),'fresh_actor_holder_directory_required')
 public=[]
 for a in request['actors']:
  root=actor_root(a);base=root.parent
  if not base.exists():protected(base.parent,owner=1000,directory=True);base.mkdir(mode=0o700);os.chown(base,1000,1000);sync(base.parent)
  protected(base,owner=1000,directory=True);root.mkdir(mode=0o700);os.chown(root,1000,1000);sync(base)
  if a['channel']=='HTTP':
   new_file(root/'credentials.json',canonical({'username':a['principal'],'password':secrets.token_urlsafe(32)}),owner=1000,group=1000)
   public.append({'actor_id':a['actor_id'],'principal':a['principal'],'channel':'HTTP','credential_file':str(root/'credentials.json'),'credential_metadata':meta(root/'credentials.json'),'credential_body_or_hash_exported':False})
  else:
   key=root/'client.key';fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
   try:command(['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out','/proc/self/fd/'+str(fd)],limit=0,pass_fds=(fd,));os.fchown(fd,1000,1000);os.fsync(fd)
   finally:os.close(fd)
   protected(key,owner=1000,private=True);csr=command(['/usr/bin/openssl','req','-new','-key',str(key),'-subj','/CN='+a['principal']],limit=16384);command(['/usr/bin/openssl','req','-verify','-noout'],data=csr,limit=4096);new_file(root/'client.csr',csr,owner=1000,group=1000)
   public.append({'actor_id':a['actor_id'],'principal':a['principal'],'channel':'native','CSR_base64':base64.b64encode(csr).decode(),'CSR_raw_sha256':sha(csr),'private_key_metadata':meta(key),'private_key_body_or_hash_exported':False})
 return {'status':'DEV_holder_materials_created_no_network_or_source_events','plan_id':request['plan_id'],'actors':public,'keys_remain_on_USERS':True}

class PrivatePasswordBatch:
 """Explicit authenticated-stdin exchange; repr/logging exposes no secrets."""
 __slots__=('_rows',)
 def __init__(self,rows):self._rows=rows
 def __repr__(self):return '<PrivatePasswordBatch redacted>'
 __str__=__repr__
 def encode_for_authenticated_management_stdin(self):return canonical({'kind':'private_DEV_password_stdin_v4','credentials':self._rows})
 def clear(self):self._rows.clear()
def holder_private_password_batch(request):
 validate_request(request);host_guard('USERS',request['source_boots']['USERS']);rows=[]
 for a in request['actors']:
  if a['channel']=='HTTP':
   p=protected(actor_root(a)/'credentials.json',owner=1000,private=True,maximum=8192);v=json.loads(p.read_bytes());need(set(v)=={'username','password'}and v['username']==a['principal']and isinstance(v['password'],str)and 32<=len(v['password'])<=256,'exact_holder_credential_required');rows.append({'actor_id':a['actor_id'],'principal':a['principal'],'password':v['password']})
 need(len({r['password']for r in rows})==22,'fresh_distinct_holder_passwords_required');return PrivatePasswordBatch(rows)

def directory_entries(raw):
 need(len(raw)<=MAX_EXPORT,'bounded_private_directory_export_required');folded=[]
 for line in raw.decode().splitlines():
  if line.startswith(' '):need(bool(folded),'invalid_LDIF_fold');folded[-1]+=line[1:]
  else:folded.append(line)
 records={};current={}
 for line in[*folded,'']:
  if not line:
   if current:
    need(len(current.get('dn',[]))==1,'unique_directory_DN_required');dn=current['dn'][0].decode().lower();need((dn==SUFFIX or dn.endswith(','+SUFFIX))and dn not in records,'bounded_unique_directory_DN_required');records[dn]=current;current={}
   continue
  if line.startswith('#'):continue
  key,sep,value=line.partition(':');need(bool(sep)and re.fullmatch('[A-Za-z][A-Za-z0-9-]*',key)is not None,'valid_LDIF_attribute_required')
  if value.startswith(':'):decoded=base64.b64decode(value[1:].lstrip(),validate=True)
  else:need(not value.startswith('<'),'external_LDIF_reference_forbidden');decoded=value.lstrip(' ').encode()
  current.setdefault(key.lower(),[]).append(decoded)
 need(len(records)<=1024,'bounded_directory_entry_inventory_required');return records
def old_directory_preserved(before,after):
 for dn,entry in before.items():
  ignored={'contextcsn'}if dn==SUFFIX else set();need(dn in after and{k:sorted(v)for k,v in entry.items()if k not in ignored}=={k:sorted(v)for k,v in after[dn].items()if k not in ignored},'existing_directory_entry_changed')
def private_delta(request,private_wire):
 validate_request(request);v=json.loads(private_wire);need(set(v)=={'kind','credentials'}and v['kind']=='private_DEV_password_stdin_v4','private_management_stdin_required');actors={a['actor_id']:a for a in request['actors']if a['channel']=='HTTP'};need(len(v['credentials'])==len(actors)==22,'complete_DEV_private_credentials_required');passwords={};blocks=[]
 for r in v['credentials']:
  need(set(r)=={'actor_id','principal','password'}and r['actor_id']in actors and r['actor_id']not in passwords,'unique_reserved_private_actor_required');a=actors[r['actor_id']];need(r['principal']==a['principal']and isinstance(r['password'],str)and 32<=len(r['password'])<=256 and'\x00'not in r['password'],'exact_private_own_credential_required');passwords[r['actor_id']]=r['password'];salt=secrets.token_bytes(16);hashed='{SSHA}'+base64.b64encode(hashlib.sha1(r['password'].encode()+salt).digest()+salt).decode();principal=a['principal'];blocks.append('dn: uid='+principal+',ou=people,'+SUFFIX+'\nobjectClass: inetOrgPerson\ncn: '+principal+'\nsn: Research\nuid: '+principal+'\ndescription: controlled '+a['approved_role']+' actor\nuserPassword: '+hashed+'\n')
 need(len(set(passwords.values()))==22,'distinct_actual_passwords_required');return ('\n'.join(blocks)+'\n').encode(),passwords
def unit(name):
 raw=command(['/usr/bin/systemctl','show',name,'--property=LoadState,ActiveState,SubState,MainPID,InvocationID,User,Group,FragmentPath,DropInPaths'],limit=16384);return dict(line.split('=',1)for line in raw.decode().splitlines()if'='in line)
def internal_apply_directory_and_resources(request,private_wire):
 """Actual one-batch add-only backend; root must review the stop beforehand.

 LDAP/DB/secret bytes and preservation remain local to INTERNAL. No automatic
 delete/rollback/retry: a partial failure retains the private backup and HOLD.
 """
 validate_request(request);host_guard('INTERNAL',request['source_boots']['INTERNAL']);config=protected(LDAP_CONFIG,maximum=16384).read_bytes();need(sha(config)==request['LDAP_config_raw_sha256'],'existing_LDAP_config_changed');need(not re.search(rb'^\s*(rootdn|rootpw)\s',config,re.M|re.I),'offline_path_requires_existing_no_admin_bootstrap');boundary=protected(LDAP_BOUNDARY_DROPIN,maximum=4096);boundary_meta=meta(boundary);need(sha(boundary.read_bytes())==LDAP_BOUNDARY_DROPIN_SHA256,'existing_LDAP_boundary_dropin_changed');delta,passwords=private_delta(request,private_wire);http=[a for a in request['actors']if a['channel']=='HTTP'];account=pwd.getpwnam('openldap');before_unit=unit(LDAP_UNIT);need(before_unit['ActiveState']=='active'and before_unit['SubState']=='running'and before_unit['User']=='openldap'and before_unit.get('FragmentPath')=='/etc/systemd/system/'+LDAP_UNIT and before_unit.get('DropInPaths')==str(LDAP_BOUNDARY_DROPIN),'actual_directory_lifecycle_required');need(not command(['/usr/bin/ss','-Hnt','state','established','( sport = :8443 )']).strip(),'active_API_connections_prevent_directory_provisioning')
 root=Path('/root')/('lab02-DEV-materials-'+request['plan_id']);need(not root.exists()and not root.is_symlink(),'fresh_private_preservation_directory_required');root.mkdir(mode=0o700);sync(root.parent);new_file(root/'new-principals.private.ldif',delta)
 preserved=False;stopped=False;result={'status':'HOLD','plan_id':request['plan_id'],'backup_directory':str(root),'private_materials_in_public_return':False,'password_transport':'authenticated_management_stdin_RAM_only_no_C_persistence_or_logging','LDAP_stop_start_review_required':True,'actual_items':[]}
 try:
  # Precheck all IDs before any LDAP mutation, using PostgreSQL's own peer UID.
  ids=[a['own_object_id']for a in http];sql="SELECT item_id FROM public.items WHERE item_id IN ("+','.join(str(n)for n in ids)+");";need(not command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-q','-t','-A','-v','ON_ERROR_STOP=1','-h','/run/lab02-db','-p','55432','-d','lab02_app','-c',sql]).strip(),'new_owned_resource_ID_already_exists')
  command(['/usr/bin/systemctl','stop',LDAP_UNIT]);stopped=True;need(unit(LDAP_UNIT)['MainPID']=='0'and unit(LDAP_UNIT)['ActiveState']=='inactive'and not(Path('/proc')/before_unit['MainPID']).exists()and not command(['/usr/bin/ss','-Hlnt','( sport = :389 )']).strip(),'LDAP_not_stopped');before_raw=command(['/usr/sbin/runuser','-u','openldap','--','/usr/sbin/slapcat','-f',str(LDAP_CONFIG),'-b',SUFFIX]);before=directory_entries(before_raw);new_entries=directory_entries(delta);need(not set(before)&set(new_entries),'new_actor_DN_already_exists');old_uids={v for e in before.values()for v in e.get('uid',[])};need(not old_uids&{a['principal'].encode()for a in http},'new_actor_UID_already_exists');new_file(root/'before.private.ldif',before_raw);(root/'mdb').mkdir(mode=0o700)
  for name in('data.mdb','lock.mdb'):
   p=protected(LDAP_MDB/name,owner=account.pw_uid,maximum=256*1024*1024);m=meta(p);shutil.copyfile(p,root/'mdb'/name);os.chmod(root/'mdb'/name,0o600)
   with(root/'mdb'/name).open('rb')as backup_file:os.fsync(backup_file.fileno())
   need(meta(p)==m and sha(p.read_bytes())==sha((root/'mdb'/name).read_bytes()),'consistent_offline_MDB_backup_failed')
  sync(root/'mdb');command(['/usr/sbin/runuser','-u','openldap','--','/usr/sbin/slapadd','-f',str(LDAP_CONFIG),'-b',SUFFIX],data=delta);after_raw=command(['/usr/sbin/runuser','-u','openldap','--','/usr/sbin/slapcat','-f',str(LDAP_CONFIG),'-b',SUFFIX]);after=directory_entries(after_raw);old_directory_preserved(before,after);need(set(after)==set(before)|set(new_entries),'unexpected_added_directory_entries')
  for dn,entry in new_entries.items():need(all(after[dn].get(k)==v for k,v in entry.items()),'actual_added_entry_differs_from_delta')
  new_file(root/'after.private.ldif',after_raw);preserved=True;command(['/usr/bin/systemctl','start',LDAP_UNIT]);stopped=False;need(unit(LDAP_UNIT)['ActiveState']=='active','LDAP_failed_to_restart');command(['/usr/sbin/runuser','-u','openldap','--','/usr/sbin/slaptest','-u','-f',str(LDAP_CONFIG)])
  import ldap3
  public=[]
  for a in http:
   dn='uid='+a['principal']+',ou=people,'+SUFFIX;c=ldap3.Connection(ldap3.Server('127.0.0.1',port=389,connect_timeout=3),user=dn,password=passwords[a['actor_id']],receive_timeout=3,raise_exceptions=False)
   try:need(c.bind(),'new_own_account_bind_failed');need(c.search(dn,'(objectClass=inetOrgPerson)',attributes=['entryUUID'])and len(c.entries)==1,'actual_new_entryUUID_unavailable');entry_uuid=str(c.entries[0]['entryUUID']);identifier(entry_uuid);public.append({'actor_id':a['actor_id'],'principal':a['principal'],'entry_uuid':entry_uuid,'own_object_id':a['own_object_id']})
   finally:c.unbind()
  # Parameter values reach a local postgres-owned Python through stdin, never argv.
  db_code="import json,sys,psycopg2\nv=json.load(sys.stdin)\nc=psycopg2.connect(host='/run/lab02-db',port=55432,dbname='lab02_app')\nwith c:\n with c.cursor()as q:\n  q.execute('SELECT item_id,owner,title FROM public.items ORDER BY item_id');before=q.fetchall();assert len(before)<=10000\n  for a in v:q.execute('INSERT INTO public.items (item_id, owner, title) VALUES (%s,%s,%s)',(a['own_object_id'],a['principal'],'controlled own fixture'))\n  q.execute('SELECT item_id,owner,title FROM public.items ORDER BY item_id');after=q.fetchall();newids={a['own_object_id']for a in v};assert [r for r in after if r[0]not in newids]==before\n  q.execute('SELECT item_id,owner FROM public.items WHERE item_id=ANY(%s) ORDER BY item_id',([a['own_object_id']for a in v],));print(json.dumps(q.fetchall()))\nc.close()\n";rows=json.loads(command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/python3','-B','-c',db_code],data=canonical(public)));need({(n,owner)for n,owner in rows}=={(a['own_object_id'],a['principal'])for a in http},'actual_new_item_owner_projection_failed');need(protected(LDAP_CONFIG).read_bytes()==config and meta(boundary)==boundary_meta and sha(boundary.read_bytes())==LDAP_BOUNDARY_DROPIN_SHA256,'existing_LDAP_configuration_or_boundary_changed');result.update(status='DEV22_original_LDAP_accounts_and_owned_items_created',accounts=public,actual_items=rows,existing_directory_entries_preserved=True,existing_item_rows_preserved=True,configuration_unchanged=True,existing_boundary_dropin_unchanged=True,LDAP_active=True,model_or_source_capture_or_GT_created=False)
 except BaseException as error:result.update(error_type=type(error).__name__,reason=str(error)if isinstance(error,ProvisionError)else'fixed_local_provisioning_failure_private_materials_retained_no_retry',directory_preservation_checked=preserved)
 finally:
  passwords.clear()
  if stopped:
   try:command(['/usr/bin/systemctl','start',LDAP_UNIT]);result['LDAP_restart_after_HOLD_attempted']=True
   except BaseException:result['LDAP_restart_after_HOLD_failed']=True
 return result

def eve_sign_native_CSRs(request,holder_public,*,CA_certificate,CA_private_key):
 validate_request(request);host_guard('EVE',request['source_boots']['EVE']);cert=protected(CA_certificate,maximum=65536);key=protected(CA_private_key,private=True,maximum=65536);need(sha(cert.read_bytes())==request['native_CA_public_sha256'],'existing_native_CA_public_pin_changed');key_before=meta(key);native={a['actor_id']:a for a in request['actors']if a['channel']=='native'};rows=holder_public['actors'];rows=[r for r in rows if r['channel']=='native'];need(len(rows)==len(native)==12,'complete_native_CSR_roster_required');seen=set();seen_public_keys=set();output=[];directory=Path('/root')/('lab02-DEV-CSRs-'+request['plan_id']);need(not directory.exists(),'fresh_public_CSR_stage_required');directory.mkdir(mode=0o700)
 for row in rows:
  actor=native.get(row['actor_id']);need(actor is not None and actor['actor_id']not in seen and row['principal']==actor['principal'],'exact_reserved_CSR_actor_required');seen.add(actor['actor_id']);csr=base64.b64decode(row['CSR_base64'],validate=True);need(0<len(csr)<=16384 and sha(csr)==row['CSR_raw_sha256'],'public_CSR_pin_changed');p=directory/(actor['actor_id']+'.csr');new_file(p,csr);command(['/usr/bin/openssl','req','-in',str(p),'-verify','-noout'],limit=4096);subject=command(['/usr/bin/openssl','req','-in',str(p),'-noout','-subject','-nameopt','RFC2253'],limit=4096).decode().strip();need(subject=='subject=CN='+actor['principal'],'CSR_subject_must_be_exact_opaque_principal');ext=directory/(actor['actor_id']+'.ext');new_file(ext,b'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n');crt=command(['/usr/bin/openssl','x509','-req','-in',str(p),'-CA',str(cert),'-CAkey',str(key),'-set_serial',str(secrets.randbits(127)+1),'-days','14','-sha256','-extfile',str(ext)],limit=32768);cp=directory/(actor['actor_id']+'.crt');new_file(cp,crt);command(['/usr/bin/openssl','verify','-purpose','sslclient','-CAfile',str(cert),str(cp)]);der=command(['/usr/bin/openssl','x509','-in',str(cp),'-outform','DER']);pub=command(['/usr/bin/openssl','x509','-in',str(cp),'-pubkey','-noout']);SPKI=command(['/usr/bin/openssl','pkey','-pubin','-outform','DER'],data=pub);output.append({'actor_id':actor['actor_id'],'principal':actor['principal'],'certificate_base64':base64.b64encode(crt).decode(),'certificate_DER_sha256':sha(der),'public_key_sha256':sha(SPKI)})
 need(len({row['public_key_sha256']for row in output})==12,'native_original_key_reused');need(meta(key)==key_before,'existing_CA_private_metadata_changed');return {'status':'DEV12_native_public_certificates_signed_existing_CA','plan_id':request['plan_id'],'actors':output,'CA_certificate_base64':base64.b64encode(cert.read_bytes()).decode(),'private_keys_read_by_Python_or_exported':False}

def holder_install_native_certificates(request,publication):
 validate_request(request);host_guard('USERS',request['source_boots']['USERS']);native={a['actor_id']:a for a in request['actors']if a['channel']=='native'};need(publication['plan_id']==request['plan_id']and len(publication['actors'])==12,'same_complete_native_publication_required');CA=base64.b64decode(publication['CA_certificate_base64'],validate=True);need(sha(CA)==request['native_CA_public_sha256'],'same_CA_required');result=[];seen=set()
 for row in publication['actors']:
  a=native.get(row['actor_id']);need(a is not None and a['actor_id']not in seen and row['principal']==a['principal'],'exact_native_holder_actor_required');seen.add(a['actor_id']);root=actor_root(a);key=protected(root/'client.key',owner=1000,private=True);before=meta(key);cert=base64.b64decode(row['certificate_base64'],validate=True);new_file(root/'client.crt',cert,owner=1000,group=1000);new_file(root/'ca.crt',CA,owner=1000,group=1000);command(['/usr/bin/openssl','verify','-purpose','sslclient','-CAfile',str(root/'ca.crt'),str(root/'client.crt')]);actual=command(['/usr/bin/openssl','pkey','-in',str(key),'-pubout','-outform','DER']);public=command(['/usr/bin/openssl','x509','-in',str(root/'client.crt'),'-pubkey','-noout']);expected=command(['/usr/bin/openssl','pkey','-pubin','-outform','DER'],data=public);der=command(['/usr/bin/openssl','x509','-in',str(root/'client.crt'),'-outform','DER']);need(actual==expected and sha(actual)==row['public_key_sha256']and sha(der)==row['certificate_DER_sha256']and meta(key)==before,'native_holder_key_pair_or_certificate_changed');result.append({'actor_id':a['actor_id'],'principal':a['principal'],'public_key_sha256':sha(actual),'certificate_DER_sha256':sha(der),'private_key_metadata':before})
 return {'status':'DEV12_native_holder_certificates_verified','plan_id':request['plan_id'],'actors':result,'private_keys_remain_on_USERS':True,'HTTP_native_activity_or_GT_created':False}
