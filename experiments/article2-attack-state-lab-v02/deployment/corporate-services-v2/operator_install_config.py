"""Approved API V2 public config/unit installation; never start/stop/enable."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import posixpath
import re
import stat
import sys
from types import SimpleNamespace
import uuid

import api_contract as contract
import operator_stage_release as stage

HERE = Path(__file__).resolve().parent
MATERIALS = HERE.parent / "corporate-cohort/validation/eve-materials-preparation-20261104T191843Z.json"
STAGED = HERE / "validation/api-v2-source-stage-20261104T191529Z.json"
BUNDLE = "/root/lab02-cohort-private-20261104T191843Z"
PUBLIC_KEY_SHA256 = "2a430dbc0528beb1447c35c6f585079a5e8c7c17d15b91d63cb2a6332448ec8d"

REMOTE = r'''
import base64,grp,hashlib,json,os,re,stat,subprocess,sys,uuid
from pathlib import Path
p=json.load(sys.stdin)
expected={'case_id','issuer_id','public_key_sha256','registry_base64','public_key_base64','registry_sha256','source_sha256','unit_sha256','staged_unit','material_receipt_sha256'}
if set(p)!=expected or str(uuid.UUID(p['case_id']))!=p['case_id'] or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',p['issuer_id']):raise ValueError('unexpected installation fields')
if os.geteuid()!=0 or Path('/etc/hostname').read_text().strip()!='INTERNAL':raise ValueError('wrong config installation role')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def protected(path,mode=None):
 path=Path(path);info=path.lstat()
 if path.resolve(strict=True)!=path or stat.S_ISLNK(info.st_mode)or info.st_uid!=0 or info.st_mode&0o022:raise ValueError('unprotected canonical source')
 if mode is not None and stat.S_IMODE(info.st_mode)!=mode:raise ValueError('unexpected source mode')
 for parent in path.parents:
  st=parent.lstat()
  if parent.resolve()!=parent or stat.S_ISLNK(st.st_mode)or not stat.S_ISDIR(st.st_mode)or st.st_uid!=0 or st.st_mode&0o022:raise ValueError('unprotected source ancestor')
 return info
root=Path('/opt/lab02-services-v2/release-v2')
names={'corporate_api_base.py','corporate_api_v2.py','api_contract.py','capture_observations_v2.py','authz_context.py'}
if set(p['source_sha256'])!=names or {x.name for x in root.iterdir()}!=names:raise ValueError('reviewed source inventory mismatch')
for name,pin in p['source_sha256'].items():
 path=root/name;info=protected(path,0o644)
 if not stat.S_ISREG(info.st_mode)or info.st_nlink!=1 or sha(path.read_bytes())!=pin:raise ValueError('reviewed deployed source mismatch')
sys.path.insert(0,str(root));import authz_context
registry_raw=base64.b64decode(p['registry_base64'],validate=True);public_raw=base64.b64decode(p['public_key_base64'],validate=True)
if len(registry_raw)>65536 or len(public_raw)>16384 or sha(registry_raw)!=p['registry_sha256']or sha(public_raw)!=p['public_key_sha256']:raise ValueError('public registry/pin mismatch')
verified=authz_context.verify_registry(registry_raw,public_raw,expected_issuer=p['issuer_id'],expected_public_key_sha256=p['public_key_sha256'])
config=Path('/etc/lab02-api-v2');unit=Path('/etc/systemd/system/lab02-api-v2.service')
for path in(config,unit,Path(str(unit)+'.d'),Path('/var/lib/lab02-api-v2')):
 if path.exists()or path.is_symlink():raise ValueError('new config/unit/state destination already exists')
protected('/etc');protected('/etc/systemd/system');protected('/var/lib')
staged=Path(p['staged_unit'])
if not re.fullmatch(r'/root/lab02-api-v2-source-stage-\d{8}T\d{6}Z/lab02-api-v2.service',str(staged)):raise ValueError('unexpected staged unit path')
info=protected(staged,0o600);unit_raw=staged.read_bytes()
if info.st_nlink!=1 or sha(unit_raw)!=p['unit_sha256']:raise ValueError('reviewed staged unit changed')
units=('lab02-api.service','lab02-db.service','lab02-ldap.service','auditd.service','lab02-data-agent.service','ssh.service','systemd-networkd.service','lab02-guest-boundary-verify.service','lab02-api-v2.service')
properties=('MainPID','InvocationID','ActiveState','SubState','LoadState','UnitFileState')
def command(argv):
 result=subprocess.run(argv,capture_output=True,timeout=20)
 if result.returncode:raise ValueError('bounded installation validation failed')
 return result
def identities():
 return {u:dict(line.split('=',1)for line in command(['/usr/bin/systemctl','show',u,'--property='+','.join(properties),'--no-pager']).stdout.decode().splitlines()if'='in line)for u in units}
before=identities()
if before['lab02-api-v2.service']['LoadState']!='not-found'or before['lab02-api-v2.service']['ActiveState']!='inactive'or before['lab02-api-v2.service']['MainPID']!='0':raise ValueError('new V2 unit already loaded/running')
for name in('lab02-api.service','lab02-db.service','lab02-ldap.service'):
 if before[name]['ActiveState']!='active'or before[name]['SubState']!='running'or int(before[name]['MainPID'])<1:raise ValueError('old required service unhealthy')
old_api=Path('/opt/lab02-services/corporate_api.py');old_sha=sha(old_api.read_bytes())
if old_sha!='f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca':raise ValueError('old API source drift')
gid=grp.getgrnam('lab02api').gr_gid
case_env=('LAB02_CASE_ID='+p['case_id']+'\nLAB02_REGISTRY_ISSUER='+p['issuer_id']+'\nLAB02_PUBLIC_KEY_SHA256='+p['public_key_sha256']+'\n').encode()
config.mkdir(mode=0o750);os.chown(config,0,gid);os.chmod(config,0o750)
contents={config/'registry.json':registry_raw,config/'issuer.pub':public_raw,config/'case.env':case_env,unit:unit_raw}
files={}
for path,raw in contents.items():
 mode=0o644 if path==unit else 0o640;group=0 if path==unit else gid
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 with os.fdopen(fd,'wb')as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
 os.chown(path,0,group);os.chmod(path,mode);info=path.lstat()
 if info.st_uid!=0 or info.st_gid!=group or stat.S_IMODE(info.st_mode)!=mode or info.st_nlink!=1 or sha(path.read_bytes())!=sha(raw):raise ValueError('installed file custody mismatch')
 files[str(path)]={'uid':info.st_uid,'gid':info.st_gid,'mode':oct(stat.S_IMODE(info.st_mode)),'sha256':sha(raw)}
loaded=authz_context.load_registry(config/'registry.json',config/'issuer.pub',expected_issuer=p['issuer_id'],expected_public_key_sha256=p['public_key_sha256'])
if loaded.registry_sha256!=verified.registry_sha256:raise ValueError('root custody verification changed registry')
unit_verify=command(['/usr/bin/systemd-analyze','verify',str(unit)])
command(['/usr/bin/systemctl','daemon-reload'])
after=identities()
if any(after[name]!=prior for name,prior in before.items()if name!='lab02-api-v2.service'):raise ValueError('preexisting service PID/invocation/state changed')
new=after['lab02-api-v2.service']
if new['LoadState']!='loaded'or new['ActiveState']!='inactive'or new['SubState']!='dead'or new['MainPID']!='0'or new['InvocationID']or new['UnitFileState']!='disabled':raise ValueError('V2 unit did not remain inactive/disabled')
if Path('/var/lib/lab02-api-v2').exists()or sha(old_api.read_bytes())!=old_sha:raise ValueError('state created or old source changed')
print(json.dumps({'status':'api_v2_config_unit_installed_inactive_disabled','case_id':p['case_id'],'issuer_id':p['issuer_id'],'public_key_sha256':p['public_key_sha256'],'registry_sha256':verified.registry_sha256,'material_receipt_sha256':p['material_receipt_sha256'],'files':files,'directory':{'uid':config.stat().st_uid,'gid':config.stat().st_gid,'mode':oct(stat.S_IMODE(config.stat().st_mode))},'services_before':before,'services_after':after,'all_preexisting_services_unchanged':True,'old_api_sha256':old_sha,'systemd_analyze_verify_returncode':unit_verify.returncode,'systemd_analyze_verify_warning_present':bool(unit_verify.stderr),'daemon_reloaded':True,'service_started_stopped_enabled':False,'state_directory_created':False,'tls_or_private_keys_copied':False,'registry_scope_expiry_claim':'installation only; publisher must replace expired schedule before actual startup'}))
'''


def public_case_env(case_id, issuer, public_pin):
    if (str(uuid.UUID(case_id)) != case_id or not isinstance(issuer, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", issuer)
            or not isinstance(public_pin, str) or not re.fullmatch(r"[a-f0-9]{64}", public_pin)):
        raise ValueError("closed opaque case/issuer/public key pin required")
    return f"LAB02_CASE_ID={case_id}\nLAB02_REGISTRY_ISSUER={issuer}\nLAB02_PUBLIC_KEY_SHA256={public_pin}\n".encode()


def run():
    materials_raw = MATERIALS.read_bytes();materials = contract.strict_json(materials_raw)["public_materials"]
    issuer = materials["issuer_id"]
    if materials["authorization_issuer_public_key_sha256"] != PUBLIC_KEY_SHA256:raise ValueError("reviewed issuer public key pin mismatch")
    staged = contract.strict_json(STAGED.read_bytes())["native"]
    source_pins = {name.split("/", 1)[1]: item["sha256"] for name, item in staged["files"].items() if name.startswith("release-v2/")}
    unit = staged["files"]["units/lab02-api-v2.service"]
    cohort_dir = HERE.parent / "corporate-cohort"
    spec = importlib.util.spec_from_file_location("api_config_readonly_eve_helper", cohort_dir / "operator_client.py")
    helper = importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
    args = SimpleNamespace(host="192.168.125.10", known_hosts=r"F:\Recherche\EVE-NG\bootstrap\known_hosts", ssh_key=None,
                           password_env="LAB02_EVE_OPERATOR_PASSWORD")
    eve = helper.connect(args)
    try:
        sftp = eve.open_sftp()
        try:
            def protected_read(path, maximum):
                info = sftp.lstat(path)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                        or not 0 < info.st_size <= maximum or sftp.normalize(path) != path):raise ValueError("root protected public registry source required")
                parent = posixpath.dirname(path)
                while True:
                    entry = sftp.lstat(parent)
                    if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != 0 or entry.st_mode & 0o022 or sftp.normalize(parent) != parent:raise ValueError("unprotected registry source ancestor")
                    if parent == "/":break
                    parent = posixpath.dirname(parent)
                with sftp.open(path, "rb") as stream:raw = stream.read(maximum + 1)
                if len(raw) != info.st_size:raise ValueError("public registry source changed")
                return raw
            registry_raw = protected_read(BUNDLE + "/registries/tr-01.json", 65536)
            public_raw = protected_read(BUNDLE + "/issuer/issuer.pub", 16384)
        finally:sftp.close()
    finally:eve.close()
    registry = contract.authz.verify_registry(registry_raw, public_raw, expected_issuer=issuer, expected_public_key_sha256=PUBLIC_KEY_SHA256)
    case = str(uuid.uuid4());public_case_env(case, issuer, PUBLIC_KEY_SHA256)
    payload = {"case_id": case, "issuer_id": issuer, "public_key_sha256": PUBLIC_KEY_SHA256,
        "registry_base64": base64.b64encode(registry_raw).decode(), "public_key_base64": base64.b64encode(public_raw).decode(),
        "registry_sha256": registry.registry_sha256, "source_sha256": source_pins, "unit_sha256": unit["sha256"],
        "staged_unit": unit["path"], "material_receipt_sha256": contract.digest(materials_raw)}
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    receipt = HERE / "validation" / ("api-v2-config-install-" + timestamp + ".json")
    report = {"schema_version": 1, "kind": "api_v2_config_unit_installation_without_start", "timestamp_utc": timestamp,
              "phase": "verified_public_registry_ready", "registry_sha256": registry.registry_sha256,
              "public_key_sha256": PUBLIC_KEY_SHA256, "issuer_id": issuer, "case_id": case}
    with receipt.open("x", encoding="utf-8") as stream:json.dump(report, stream, indent=2, sort_keys=True)
    native_helper = stage.helpers();soc = native_helper.ssh_client(native_helper.GUEST_PINS);guest = native_helper.ssh_client(native_helper.GUEST_PINS)
    channel = None
    try:
        soc.connect("192.168.125.20", username="lab02", key_filename=str(native_helper.KEY), look_for_keys=False, allow_agent=False,
                    timeout=10, auth_timeout=10, banner_timeout=10)
        channel = soc.get_transport().open_channel("direct-tcpip", ("10.10.40.5", 22), ("192.168.125.1", 0), timeout=10)
        guest.connect("10.10.40.5", username="lab02", key_filename=str(native_helper.KEY), sock=channel, look_for_keys=False,
                      allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
        report["transport"] = {"route": ["192.168.125.20", "10.10.40.5"], "host_key_fingerprints": {
            "192.168.125.20": native_helper.fingerprint(soc), "10.10.40.5": native_helper.fingerprint(guest)}, "agent_forwarding": False}
        report["native"] = native_helper.execute(guest, ["sudo", "-n", "/usr/bin/python3", "-B", "-c", REMOTE], source=json.dumps(payload), timeout=50)
        report["phase"] = "public_config_unit_installed_inactive_disabled"
    except Exception:
        report["phase"] = "refused_or_partial_preserve_installed_files"
        raise
    finally:
        guest.close()
        if channel is not None:channel.close()
        soc.close()
        receipt.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return receipt


if __name__ == "__main__":print(json.dumps({"receipt": str(run())}))
