"""Explicit approved public-source staging only. No context/credential rollout.

New /opt v2 files plus a new private /root source-review directory. No /etc
writes, unit installation, daemon reload, service action, audit or nft action.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
V1 = HERE.parent / "native-state-sensor"
if str(V1) not in sys.path:sys.path.insert(0, str(V1))
from operator_prepare_install import GUEST_PINS, KEY, TARGETS, execute, fingerprint, ssh_client

MODULES = {"native_v2_contract.py", "native_v2_producer.py", "native_v2_context.py", "prepare_windows.py", "service.py", "collector.py", "authz_context.py"}
UNIT = "lab02-data-agent-v2.service"
BASE_PINS = {"service.py": "d8c1b1377c9bf086ecafc51559cc48019599b8db721df4d7b152cd2e091c3cef",
             "contract.py": "b6ffbc4cfd5e7ee4e0e2cbca599c8cc5fb39731f149d059413c0b7603b381653"}

REMOTE = r'''
import ast,base64,hashlib,importlib.util,json,os,re,stat,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin);asset=p["asset"];destination=Path("/opt/lab02/native-state-sensor-v2");stage=Path(p["stage"])
modules={"native_v2_contract.py","native_v2_producer.py","native_v2_context.py","prepare_windows.py","service.py","collector.py","authz_context.py"}
if asset not in {"DMZ","INTERNAL"} or os.uname().nodename!=asset or os.geteuid()!=0:raise ValueError("native-v2 source-stage asset/root mismatch")
if not re.fullmatch(r"/root/native-v2-source-stage-\d{8}T\d{6}Z",str(stage)):raise ValueError("source-review root path not fixed")
if set(p["modules"])!=modules or set(p["module_sha256"])!=modules:raise ValueError("native-v2 public source inventory differs")
def protected_directory(path):
 if not path.is_absolute() or path.resolve()!=path:raise ValueError("noncanonical source stage ancestor")
 for parent in (path,*path.parents):
  info=parent.lstat()
  if parent.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise ValueError("source stage ancestor not protected root directory")
protected_directory(destination.parent);protected_directory(stage.parent)
if destination.exists() or destination.is_symlink() or stage.exists() or stage.is_symlink():raise ValueError("new native-v2 source destinations must be absent")
def command(argv):
 r=subprocess.run(argv,capture_output=True,text=True,timeout=10)
 if r.returncode:raise ValueError("fixed source-stage read verification failed")
 return r.stdout
def state():
 names=["ssh.service","systemd-networkd.service","auditd.service","lab02-data-agent.service","apache2.service"] if asset=="DMZ" else ["ssh.service","systemd-networkd.service","auditd.service","lab02-data-agent.service","lab02-db.service","lab02-dns.service"]
 value={}
 for name in names:
  item=dict(line.split("=",1) for line in command(["/usr/bin/systemctl","show",name,"--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ExecMainStartTimestampMonotonic"]).splitlines())
  if item.get("LoadState")!="loaded" or item.get("ActiveState")!="active":raise ValueError("protected non-recovery service not active")
  value[name]=item
 return value
before=state()
base={}
for name,expected in p["base_pins"].items():
 path=Path("/opt/lab02/native-state-sensor")/name;s=path.lstat()
 if path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022 or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:raise ValueError("reviewed native-v1 helper source changed")
 base[name]=expected
decoded={}
for name,encoded in p["modules"].items():
 raw=base64.b64decode(encoded,validate=True)
 if len(raw)>131072 or hashlib.sha256(raw).hexdigest()!=p["module_sha256"][name]:raise ValueError("public module pin/size mismatch")
 ast.parse(raw.decode("utf-8"),filename=name);decoded[name]=raw
unit=base64.b64decode(p["unit"],validate=True)
if len(unit)>16384 or hashlib.sha256(unit).hexdigest()!=p["unit_sha256"]:raise ValueError("public staged unit pin mismatch")
destination.mkdir(mode=0o755);os.chmod(destination,0o755);stage.mkdir(mode=0o700)
def write_new(path,raw,mode):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),mode)
for name,raw in decoded.items():write_new(destination/name,raw,0o644)
write_new(stage/"lab02-data-agent-v2.service",unit,0o600)
pins={"schema_version":2,"asset_id":asset,"kind":"public_native_v2_source_stage_only","runtime_source_directory":str(destination),"module_sha256":p["module_sha256"],"unit_sha256":p["unit_sha256"],"reviewed_v1_source_sha256":base,"etc_written":False,"unit_installed":False,"daemon_reloaded":False,"service_action":False,"credential_or_registry_staged":False}
write_new(stage/"source-manifest.json",(json.dumps(pins,sort_keys=True,indent=2)+"\n").encode(),0o600)
write_new(stage/"source-pins.json",(json.dumps({"modules":p["module_sha256"],"unit_sha256":p["unit_sha256"]},sort_keys=True,indent=2)+"\n").encode(),0o600)
if {path.name for path in destination.iterdir()}!=modules:raise ValueError("new source directory contains extra files")
sys.path.insert(0,str(destination));sys.dont_write_bytecode=True
import native_v2_contract,native_v2_producer,authz_context
for name in ("service.py","collector.py"):
 spec=importlib.util.spec_from_file_location("native_v2_source_stage_"+name.replace(".","_"),destination/name);module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
if Path(authz_context.__file__).resolve()!=destination/"authz_context.py":raise ValueError("shared authorization module import was shadowed")
command(["/usr/bin/systemd-analyze","verify",str(stage/"lab02-data-agent-v2.service")])
metadata={}
for path in destination.iterdir():
 s=path.lstat()
 if path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_gid!=0 or stat.S_IMODE(s.st_mode)!=0o644 or hashlib.sha256(path.read_bytes()).hexdigest()!=p["module_sha256"][path.name]:raise ValueError("new source file metadata/hash mismatch")
 metadata[path.name]={"sha256":p["module_sha256"][path.name],"uid":s.st_uid,"gid":s.st_gid,"mode":oct(stat.S_IMODE(s.st_mode)),"bytes":s.st_size}
if {path.name for path in destination.iterdir()}!=modules:raise ValueError("imports unexpectedly wrote source cache/extras")
after=state()
if before!=after:raise ValueError("protected non-recovery service identity changed during source-only stage")
print(json.dumps({"schema_version":2,"asset_id":asset,"status":"public_native_v2_source_staged_only","runtime_source_directory":str(destination),"private_review_directory":str(stage),"module_metadata":metadata,"staged_unit_sha256":p["unit_sha256"],"source_manifest_sha256":hashlib.sha256((stage/"source-manifest.json").read_bytes()).hexdigest(),"base_source_sha256":base,"ast_validated_modules":sorted(modules),"runtime_imports_without_context_load":["native_v2_contract","native_v2_producer","authz_context","service.py","collector.py"],"offline_modules_ast_only":["native_v2_context.py","prepare_windows.py"],"unit_syntax_verified_not_installed":True,"protected_services_before":before,"protected_services_after":after,"excluded_recovery_units":["lab02-api.service","lab02-ldap.service"] if asset=="INTERNAL" else [],"etc_written":False,"unit_installed":False,"daemon_reloaded":False,"services_started_stopped_restarted_enabled":False,"audit_changed":False,"network_changed":False,"credential_or_registry_staged":False}))
'''


def run():
    import paramiko
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    payloads = {name: (LAB / name if name == "authz_context.py" else HERE / name).read_bytes() for name in MODULES}
    hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in payloads.items()}
    unit = (HERE / UNIT).read_bytes()
    path = HERE / "validation" / ("native-v2-public-source-stage-" + timestamp + ".json")
    path.parent.mkdir(exist_ok=True)
    report = {"schema_version": 2, "kind": "public_native_v2_source_staging_not_activation",
              "timestamp_utc": timestamp, "module_sha256": hashes, "unit_sha256": hashlib.sha256(unit).hexdigest(),
              "private_key_copied": False, "context_or_credentials_copied": False,
              "live_service_or_policy_actions": False, "targets": {}}
    with path.open("x", encoding="utf-8") as stream:json.dump(report, stream, sort_keys=True, indent=2)
    key = paramiko.Ed25519Key.from_private_key_file(str(KEY))
    soc = ssh_client(GUEST_PINS)
    try:
        soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False, allow_agent=False, timeout=10)
        for asset, ip in TARGETS.items():
            channel = soc.get_transport().open_channel("direct-tcpip", (ip, 22), ("192.168.125.1", 0), timeout=10)
            guest = ssh_client(GUEST_PINS)
            try:
                guest.connect(ip, username="lab02", pkey=key, sock=channel, look_for_keys=False, allow_agent=False, timeout=10)
                payload = {"asset": asset, "stage": "/root/native-v2-source-stage-" + timestamp,
                    "modules": {name: base64.b64encode(raw).decode() for name, raw in payloads.items()}, "module_sha256": hashes,
                    "unit": base64.b64encode(unit).decode(), "unit_sha256": report["unit_sha256"], "base_pins": BASE_PINS}
                report["targets"][asset] = execute(guest, ["sudo", "-n", "/usr/bin/python3", "-I", "-B", "-u", "-c", REMOTE], source=json.dumps(payload), timeout=40)
                report["targets"][asset]["ssh_public_fingerprint"] = fingerprint(guest)
                path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            finally:
                guest.close(); channel.close()
    finally:soc.close()
    return path
