"""Fixed original tr-11 development activation, no capture or client action."""
import base64
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent;V1=HERE.parent/"native-state-sensor"
sys.path.insert(0,str(V1))
from operator_prepare_install import EVE_PINS,GUEST_PINS,KEY,TARGETS,execute,fingerprint,ssh_client

REMOTE=r'''
import base64,hashlib,importlib.util,json,os,stat,subprocess,sys,time
from pathlib import Path
sys.dont_write_bytecode=True;sys.path.insert(0,"/opt/lab02/native-state-sensor-v2")
from native_v2_contract import secure_file,sha,strict_json,validate_enrollment,canonical
import authz_context
p=json.load(sys.stdin);asset=p["asset"];role=asset.lower();root=Path("/etc/lab02-native-context-v2")
if os.geteuid()!=0 or os.uname().nodename!=asset:raise ValueError("fixed native activation identity differs")
def command(argv):
 r=subprocess.run(argv,capture_output=True,timeout=12)
 if r.returncode:raise ValueError("fixed development activation validation command failed")
 return r.stdout
def unit(name):return dict(line.split("=",1) for line in command(["/usr/bin/systemctl","show",name,"--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup,UnitFileState"]).decode().splitlines())
def state():
 names=["ssh.service","systemd-networkd.service","auditd.service"]+(["apache2.service"] if asset=="DMZ" else ["lab02-api.service","lab02-ldap.service","lab02-db.service","lab02-dns.service"])
 services={name:unit(name) for name in names}
 if any(v.get("ActiveState")!="active" for v in services.values()):raise ValueError("protected business service not healthy")
 audit=dict(line.split(None,1) for line in command(["/usr/sbin/auditctl","-s"]).decode().splitlines() if len(line.split(None,1))==2)
 if audit.get("enabled")!="1" or audit.get("lost")!="0" or audit.get("backlog")!="0":raise ValueError("audit status differs")
 helper=Path("/usr/local/libexec/lab02-guest-boundary-native-v1.py")
 if sha(secure_file(helper,131072)[0])!="78ac88768df37d6ab2aed7bd4bb1de69f0f88b86cb2e53b33dd2143bf7b3bee0":raise ValueError("boundary helper source changed")
 spec=importlib.util.spec_from_file_location("native_development_boundary",helper);m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
 kernel=strict_json(command(["/usr/sbin/nft","-j","list","table","inet","lab02_"+role+"_filter"]))
 fp=m.fingerprint(kernel,role)
 if fp!=p["boundary_fingerprint"]:raise ValueError("enrolled native boundary changed")
 verify=strict_json(command(["/usr/bin/python3","-I","-B",str(helper),"verify"]))
 return {"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"machine_id_sha256":sha(Path("/etc/machine-id").read_bytes()),"services":services,"boundary_fingerprint":fp,"boundary_verify":verify,"audit_lost":audit["lost"],"audit_mode":audit["enabled"],"audit_rules_sha256":sha(command(["/usr/sbin/auditctl","-l"])),"network_sha256":sha(command(["/usr/sbin/ip","-j","address","show"])),"routes_sha256":sha(command(["/usr/sbin/ip","-j","route","show","table","all"]))}
for name,expected in p["source_matrix"].items():
 raw,meta=secure_file(Path("/opt/lab02/native-state-sensor-v2")/name,131072)
 if sha(raw)!=expected or meta["mode"]!=0o644 or meta["gid"]!=0:raise ValueError("native v2 source matrix changed")
if {x.name for x in Path("/opt/lab02/native-state-sensor-v2").iterdir()}!=set(p["source_matrix"]):raise ValueError("native v2 unreserved source files")
for name,expected in p["base_matrix"].items():
 if sha(secure_file(Path("/opt/lab02/native-state-sensor")/name,131072)[0])!=expected:raise ValueError("native v1 source changed")
enrollment_raw,_=secure_file(root/"enrollment.json");enrollment=validate_enrollment(strict_json(enrollment_raw))
if enrollment["asset_id"]!=asset or enrollment["issuer_id"]!=p["issuer_id"] or enrollment["public_key_sha256"]!=p["public_key_sha256"]:raise ValueError("context enrollment differs")
pub,_=secure_file(root/"issuer.pub");old,_=secure_file(root/"signed-registry.json")
if sha(old)!=p["old_registry_sha256"]:raise ValueError("original installed tr01 policy changed")
new=base64.b64decode(p["registry_base64"],validate=True)
registry=authz_context.verify_registry(new,pub,expected_issuer=p["issuer_id"],expected_public_key_sha256=p["public_key_sha256"])
if sha(new)!=p["registry_sha256"] or registry.registry_id==authz_context.verify_registry(old,pub,expected_issuer=p["issuer_id"],expected_public_key_sha256=p["public_key_sha256"]).registry_id:raise ValueError("new original development policy identity invalid")
transport_raw,_=secure_file(root/"native-transport.json");transport=strict_json(transport_raw)
expectedpeer={"ip":"10.10.20.10" if asset=="DMZ" else "10.10.10.10","certificate_sha256":p["qa_sha256"] if asset=="DMZ" else p["svc_sha256"]}
if transport["allowed_peers"]!=[expectedpeer]:raise ValueError("actual one-pair transport pin differs")
old_config,_=secure_file(Path("/etc/lab02-native/config.json"));legacy=strict_json(old_config)
if {k:v for k,v in transport.items() if k!="allowed_peers"}!={k:v for k,v in legacy.items() if k!="allowed_peers"}:raise ValueError("old native transport mutated")
if asset=="DMZ" and enrollment["outgoing_credentials"]!=[{"peer_certificate_sha256":p["qa_sha256"],"certificate_sha256":p["svc_sha256"],"certificate_path":str(root/"tls/active.crt"),"private_key_path":str(root/"tls/active.key")}]:raise ValueError("own service mapping differs")
privatepaths=[Path("/etc/lab02-native/server.key")]+([root/"tls/active.key",Path("/etc/lab02-native/remote-client.key")] if asset=="DMZ" else [])
privatebefore={str(path):secure_file(path,16384)[0] for path in privatepaths}
before=state();oldunit=unit("lab02-data-agent.service");newunit=unit("lab02-data-agent-v2.service")
if oldunit["ActiveState"]!="active" or oldunit["UnitFileState"]!="disabled" or newunit["ActiveState"]!="inactive" or newunit["UnitFileState"]!="disabled":raise ValueError("expected old active/new inactive disabled units differ")
backup=Path("/root/native-v2-policy-backup-"+p["timestamp"]+"-"+role);backup.mkdir(mode=0o700)
def write_new(path,raw,mode,gid):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:os.fchown(f.fileno(),0,gid);f.write(raw);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),mode)
write_new(backup/"signed-registry-original-tr01.json",old,0o600,0)
temporary=root/(".signed-registry-"+p["timestamp"]+".new");write_new(temporary,new,0o640,62020);os.replace(temporary,root/"signed-registry.json")
command(["/usr/bin/systemctl","stop","lab02-data-agent.service"])
command(["/usr/bin/systemctl","start","lab02-data-agent-v2.service"])
time.sleep(.2)
after=state();native=unit("lab02-data-agent-v2.service");legacyunit=unit("lab02-data-agent.service")
if before!=after or native["ActiveState"]!="active" or native["SubState"]!="running" or native["UnitFileState"]!="disabled" or legacyunit["ActiveState"]!="inactive" or legacyunit["UnitFileState"]!="disabled":raise ValueError("native-only switch did not preserve bounded state")
pid=int(native["MainPID"]);proc=Path("/proc")/str(pid)
if os.readlink(proc/"exe")!="/usr/bin/python3.12" or os.readlink(proc/"cwd")!="/opt/lab02/native-state-sensor-v2" or native["ControlGroup"] not in (proc/"cgroup").read_text() or set(next(line for line in (proc/"status").read_text().splitlines() if line.startswith("Uid:")).split()[1:])!={"62020"}:raise ValueError("actual native v2 process identity differs")
listeners=command(["/usr/bin/ss","-H","-ltnp","( sport = :9443 )"]).decode().strip().splitlines();address="10.10.10.10" if asset=="DMZ" else "10.10.30.10"
if len(listeners)!=1 or address+":9443" not in listeners[0] or "pid="+str(pid)+"," not in listeners[0]:raise ValueError("actual dataIP9443 listener differs")
if any(secure_file(Path(path),16384)[0]!=raw for path,raw in privatebefore.items()):raise ValueError("existing own-role private key bytes changed")
if secure_file(root/"enrollment.json")[0]!=enrollment_raw or secure_file(root/"native-transport.json")[0]!=transport_raw or secure_file(Path("/etc/lab02-native/config.json"))[0]!=old_config:raise ValueError("context or legacy transport changed")
actual,meta=secure_file(root/"signed-registry.json")
if actual!=new or meta["mode"]!=0o640 or meta["gid"]!=62020:raise ValueError("atomic policy owner/mode differs")
print(json.dumps({"schema_version":2,"asset_id":asset,"status":"original_tr11_development_native_v2_active_disabled","before":before,"after":after,"previous_native_unit":oldunit,"native_v1_after":legacyunit,"native_v2_after":native,"listener":listeners,"source_matrix_sha256":sha(canonical(p["source_matrix"])),"new_registry_file_sha256":sha(new),"registry_reference":{"issuer_id":registry.issuer_id,"registry_id":registry.registry_id,"public_key_sha256":registry.public_key_sha256},"old_registry_preserved":str(backup/"signed-registry-original-tr01.json"),"old_registry_sha256":sha(old),"private_keys_unchanged":True,"api_v2_started":False,"traffic_generated":False,"capture_started":False}))
'''


def run():
 import paramiko
 timestamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
 history=json.loads((HERE/"validation/native-v2-context-install-20261104T194030Z.json").read_bytes())
 source=json.loads((HERE/"validation/native-v2-public-source-stage-20261104T192528Z.json").read_bytes())
 out=HERE/"validation"/("native-v2-development-activation-"+timestamp+".json")
 report={"schema_version":2,"kind":"actual_original_tr11_development_native_activation_no_traffic","timestamp_utc":timestamp,"targets":{},"other_unit_actions":False,"traffic_generated":False}
 def save(phase):report["phase"]=phase;out.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n",encoding="utf-8")
 with out.open("x",encoding="utf-8") as f:json.dump(report,f)
 eve=ssh_client(EVE_PINS);soc=ssh_client(GUEST_PINS)
 try:
  eve.connect("192.168.125.10",username="root",password=os.environ.pop("LAB02_EVE_OPERATOR_PASSWORD"),look_for_keys=False,allow_agent=False,timeout=10)
  registry=execute(eve,["/usr/bin/python3","-I","-B","-c",'import base64,hashlib,json,stat;from pathlib import Path;p=Path("/root/lab02-cohort-private-20261104T191843Z/registries/tr-11.json");s=p.lstat();assert s.st_uid==0 and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_mode&0o077==0 and p.resolve()==p;r=p.read_bytes();print(json.dumps({"registry_base64":base64.b64encode(r).decode(),"registry_sha256":hashlib.sha256(r).hexdigest()}))'])
  key=paramiko.Ed25519Key.from_private_key_file(str(KEY));soc.connect("192.168.125.20",username="lab02",pkey=key,look_for_keys=False,allow_agent=False,timeout=10)
  for asset,ip in TARGETS.items():
   ch=soc.get_transport().open_channel("direct-tcpip",(ip,22),("192.168.125.1",0),timeout=10);guest=ssh_client(GUEST_PINS)
   try:
    guest.connect(ip,username="lab02",pkey=key,sock=ch,look_for_keys=False,allow_agent=False,timeout=10)
    installed=history["targets"][asset]["apply"]
    payload={"asset":asset,"timestamp":timestamp,"source_matrix":source["module_sha256"],"base_matrix":source["targets"][asset]["base_source_sha256"],"issuer_id":history["issuer_id"],"public_key_sha256":history["public_key_sha256"],"old_registry_sha256":installed["registry_file_sha256"],"boundary_fingerprint":installed["after"]["boundary_fingerprint"],"qa_sha256":installed["qa_certificate_sha256"],"svc_sha256":installed["own_service_certificate_sha256"],**registry}
    report["targets"][asset]=execute(guest,["sudo","-n","/usr/bin/python3","-I","-B","-u","-c",REMOTE],source=json.dumps(payload),timeout=50)
    report["targets"][asset]["ssh_public_fingerprint"]=fingerprint(guest);save(asset.lower()+"_active_disabled")
   finally:guest.close();ch.close()
  save("both_roles_native_v2_active_disabled_no_client_or_capture")
 except Exception as e:report["error_class"]=type(e).__name__;report["failed_phase"]=report.get("phase","initialization");save("activation_refused_or_failed");raise ValueError("bounded native activation failed; sanitized receipt retained") from None
 finally:soc.close();eve.close()
 return out
