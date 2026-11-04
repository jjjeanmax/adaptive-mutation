"""Explicit reviewed one-pair context/unit staging. Never native activation.

The operator provides the already authorized EVE credential ephemerally in the
process environment. Selected role bytes travel only in memory and SSH stdin.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent;LAB=HERE.parents[1];V1=HERE.parent/"native-state-sensor"
if str(V1) not in sys.path:sys.path.insert(0,str(V1))
from operator_prepare_install import EVE_PINS,GUEST_PINS,KEY,TARGETS,execute,fingerprint,ssh_client

BUNDLE="/root/lab02-cohort-private-20261104T191843Z"
SOURCE_RECEIPT=HERE/"validation/native-v2-public-source-stage-20261104T192528Z.json"
MATERIAL_RECEIPT=LAB/"deployment/corporate-cohort/validation/eve-materials-preparation-20261104T191843Z.json"

READ_MATERIAL=r'''
import base64,hashlib,json,os,stat
from pathlib import Path
root=Path("/root/lab02-cohort-private-20261104T191843Z")
def read(relative,limit):
 path=root/relative
 if path.resolve()!=path:raise ValueError("cohort material canonical path changed")
 for item in (path,*path.parents):
  s=item.lstat()
  mask=0o077 if item==root or root in item.parents else 0o022
  if item.is_symlink() or s.st_uid!=0 or s.st_mode&mask:raise ValueError("operator role material custody changed")
 s=path.stat()
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or not 0<s.st_size<=limit:raise ValueError("operator role material bounds changed")
 return path.read_bytes()
if os.geteuid()!=0 or not Path("/opt/unetlab").is_dir():raise ValueError("exact EVE operator required")
receipt=json.loads(read("public-receipt.json",65536))
files={name:base64.b64encode(read(relative,limit)).decode() for name,relative,limit in (
 ("qa_certificate_base64","native/qa_tr/client.crt",16384),
 ("service_certificate_base64","native/dmz_svc_tr/client.crt",16384),
 ("service_private_key_base64","native/dmz_svc_tr/client.key",16384),
 ("signed_registry_base64","registries/tr-01.json",65536),
 ("issuer_public_key_base64","issuer/issuer.pub",4096))}
print(json.dumps({"public_receipt":receipt,"selected_role_files":files}))
'''

STAGE_HELPER=r'''
import base64,hashlib,json,os,re,stat,sys
from pathlib import Path
p=json.load(sys.stdin);path=Path(p["path"])
if os.geteuid()!=0 or not re.fullmatch(r"/root/native-v2-context-installer-\d{8}T\d{6}Z.py",str(path)):raise ValueError("fixed installer stage scope required")
if path.parent.resolve()!=path.parent or path.parent.lstat().st_uid!=0 or path.parent.lstat().st_mode&0o077:raise ValueError("private root stage parent changed")
raw=base64.b64decode(p["source"],validate=True)
if not 0<len(raw)<=65536 or hashlib.sha256(raw).hexdigest()!=p["sha256"]:raise ValueError("reviewed installer source differs")
compile(raw,str(path),"exec")
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
print(json.dumps({"path":str(path),"source_sha256":p["sha256"],"private_payload_saved":False}))
'''


def run():
    import paramiko
    credential=os.environ.pop("LAB02_EVE_OPERATOR_PASSWORD")
    timestamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output=HERE/"validation"/("native-v2-context-install-"+timestamp+".json")
    source=SOURCE_RECEIPT.read_bytes();source_history=json.loads(source)
    creation=json.loads(MATERIAL_RECEIPT.read_bytes())["public_materials"]
    installer=(HERE/"install_context.py").read_bytes();installer_sha=hashlib.sha256(installer).hexdigest()
    report={"schema_version":2,"kind":"actual_native_v2_context_unit_install_not_activation","timestamp_utc":timestamp,
        "installer_sha256":installer_sha,"source_stage_receipt_sha256":hashlib.sha256(source).hexdigest(),
        "materials_bundle":BUNDLE,"targets":{},"service_actions_performed":False,"traffic_generated":False,
        "ca_or_issuer_private_exported":False,"qa_private_key_exported":False,"private_payload_persisted":False}
    def save(phase):
        report["phase"]=phase;output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    with output.open("x",encoding="utf-8") as stream:json.dump(report,stream,sort_keys=True,indent=2)
    eve=ssh_client(EVE_PINS);soc=ssh_client(GUEST_PINS)
    try:
        eve.connect("192.168.125.10",username="root",password=credential,look_for_keys=False,allow_agent=False,timeout=10)
        del credential
        materials=execute(eve,["/usr/bin/python3","-I","-B","-c",READ_MATERIAL],timeout=20)
        if materials["public_receipt"]!=creation:raise ValueError("EVE materials public receipt differs from original creation receipt")
        files=materials["selected_role_files"]
        public_key_sha=hashlib.sha256(base64.b64decode(files["issuer_public_key_base64"])).hexdigest()
        if public_key_sha!=creation["authorization_issuer_public_key_sha256"]:raise ValueError("independent issuer pin changed")
        report["eve_ssh_public_fingerprint"]=fingerprint(eve)
        report["public_key_sha256"]=public_key_sha;report["issuer_id"]=creation["issuer_id"]
        save("selected_pair_acquired_in_memory_from_pinned_eve")
        key=paramiko.Ed25519Key.from_private_key_file(str(KEY))
        soc.connect("192.168.125.20",username="lab02",pkey=key,look_for_keys=False,allow_agent=False,timeout=10)
        report["soc_ssh_public_fingerprint"]=fingerprint(soc)
        for asset,ip in TARGETS.items():
            channel=soc.get_transport().open_channel("direct-tcpip",(ip,22),("192.168.125.1",0),timeout=10)
            guest=ssh_client(GUEST_PINS)
            try:
                guest.connect(ip,username="lab02",pkey=key,sock=channel,look_for_keys=False,allow_agent=False,timeout=10)
                helper="/root/native-v2-context-installer-"+timestamp+".py"
                staged=execute(guest,["sudo","-n","/usr/bin/python3","-I","-B","-c",STAGE_HELPER],
                    source=json.dumps({"path":helper,"source":base64.b64encode(installer).decode(),"sha256":installer_sha}))
                payload={"schema_version":2,"asset_id":asset,"source_stage":"/root/native-v2-source-stage-20261104T192528Z",
                    "source_manifest_sha256":source_history["targets"][asset]["source_manifest_sha256"],
                    "issuer_id":creation["issuer_id"],"public_key_sha256":public_key_sha,
                    "registry_file_sha256":hashlib.sha256(base64.b64decode(files["signed_registry_base64"])).hexdigest(),
                    "qa_certificate_sha256":creation["native_client_certificate_sha256"]["qa_tr"],
                    "service_certificate_sha256":creation["native_client_certificate_sha256"]["dmz_svc_tr"],
                    **{name:value for name,value in files.items() if name!="service_private_key_base64"},
                    "service_private_key_base64":files["service_private_key_base64"] if asset=="DMZ" else None}
                launch="import runpy,sys;sys.path.insert(0,'/opt/lab02/native-state-sensor-v2');runpy.run_path("+repr(helper)+",run_name='__main__')"
                argv=["sudo","-n","/usr/bin/python3","-I","-B","-c",launch]
                planned=execute(guest,argv,source=json.dumps(payload),timeout=55)
                if planned["status"]!="native_v2_config_unit_review_plan_only":raise ValueError("explicit plan not returned")
                report["targets"][asset]={"staged_installer":staged,"plan":planned,"ssh_public_fingerprint":fingerprint(guest)}
                save(asset.lower()+"_plan_saved_before_apply")
                applied=execute(guest,[*argv,"--apply"],source=json.dumps(payload),timeout=55)
                if applied["status"]!="native_v2_config_and_unit_installed_not_started":raise ValueError("bounded configuration install did not finish")
                report["targets"][asset]["apply"]=applied
                save(asset.lower()+"_context_unit_installed_not_started")
            finally:guest.close();channel.close()
        save("both_roles_context_and_unit_installed_no_activation")
    except Exception as error:
        report["failed_phase"]=report.get("phase","initialization");report["error_class"]=type(error).__name__
        save("bounded_install_refused_or_failed");raise ValueError("native-v2 bounded install failed; sanitized receipt retained") from None
    finally:soc.close();eve.close()
    return output


if __name__=="__main__":print(run())
