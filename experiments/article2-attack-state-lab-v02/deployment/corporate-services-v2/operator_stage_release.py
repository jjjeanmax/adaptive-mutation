"""Explicit source-only V2 staging on INTERNAL. No service/config activation."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import api_contract as contract
import stage_release

HERE = Path(__file__).resolve().parent
BOOTSTRAP = Path(r"F:\Recherche\EVE-NG\bootstrap")
UNITS = ("lab02-api.service", "lab02-db.service", "lab02-ldap.service", "auditd.service", "lab02-data-agent.service",
         "ssh.service", "systemd-networkd.service", "lab02-guest-boundary-verify.service", "lab02-api-v2.service")
UNIT_FIELDS = ("MainPID", "InvocationID", "ActiveState", "SubState", "LoadState", "UnitFileState")

REMOTE = r'''
import ast,base64,hashlib,json,os,re,stat,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin)
if set(p)!={"timestamp","files","manifest_sha256","baseline","preflight_sha256"}:raise ValueError("unexpected operator scope")
if not re.fullmatch(r"\d{8}T\d{6}Z",p["timestamp"]):raise ValueError("unexpected stage timestamp")
def sha(raw):return hashlib.sha256(raw).hexdigest()
units=("lab02-api.service","lab02-db.service","lab02-ldap.service","auditd.service","lab02-data-agent.service","ssh.service","systemd-networkd.service","lab02-guest-boundary-verify.service","lab02-api-v2.service")
fields=("MainPID","InvocationID","ActiveState","SubState","LoadState","UnitFileState")
def command(args):
 r=subprocess.run(args,capture_output=True,timeout=15)
 if r.returncode:raise ValueError("read-only validation command failed")
 return r.stdout
def services():
 output={}
 for unit in units:
  raw=command(["/usr/bin/systemctl","show",unit,"--property="+",".join(fields),"--no-pager"]).decode()
  output[unit]=dict(line.split("=",1) for line in raw.splitlines() if "=" in line)
 return output
def canonical_root(path):
 path=Path(path)
 if not path.is_absolute() or path.resolve(strict=True)!=path:raise ValueError("noncanonical staging parent")
 for parent in (path,*path.parents):
  info=parent.lstat()
  if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise ValueError("unprotected staging parent")
 return path
if os.geteuid()!=0 or Path("/etc/hostname").read_text().strip()!="INTERNAL":raise ValueError("wrong target role")
for parent in ("/opt","/root","/etc","/var/lib"):canonical_root(parent)
new_paths=("/opt/lab02-services-v2","/etc/lab02-api-v2","/var/lib/lab02-api-v2","/etc/systemd/system/lab02-api-v2.service","/etc/systemd/system/lab02-api-v2.service.d")
if any(Path(name).exists() or Path(name).is_symlink() for name in new_paths):raise ValueError("V2 target already exists; no overwrite authorized")
stage=Path("/root/lab02-api-v2-source-stage-"+p["timestamp"])
if stage.exists() or stage.is_symlink():raise ValueError("operator stage already exists")
expected={"release-v2/api_contract.py","release-v2/corporate_api_v2.py","release-v2/capture_observations_v2.py","release-v2/corporate_api_base.py","release-v2/authz_context.py","units/lab02-api-v2.service","source-pins.json","manifest.json"}
if set(p["files"])!=expected:raise ValueError("unexpected file or credential material")
bodies={name:base64.b64decode(raw,validate=True) for name,raw in p["files"].items()}
if any(len(raw)>131072 for raw in bodies.values()) or sha(bodies["manifest.json"])!=p["manifest_sha256"]:raise ValueError("source bundle bound/pin mismatch")
manifest=json.loads(bodies["manifest.json"])
if (manifest.get("kind")!="source_only_api_v2_release_not_installed" or manifest.get("activated")is not False or manifest.get("credentials_included")is not False or manifest.get("registry_created")is not False or set(manifest.get("files_sha256",{}))!=expected-{"manifest.json"}):raise ValueError("not the reviewed public source bundle")
if any(sha(bodies[name])!=pin for name,pin in manifest["files_sha256"].items()):raise ValueError("source file checksum mismatch")
for name in expected:
 if name.endswith(".py"):ast.parse(bodies[name],filename=name)
baseline=services()
if baseline!=p["baseline"]:raise ValueError("existing service PID/invocation/state differs from reviewed preflight")
old_api=Path("/opt/lab02-services/corporate_api.py")
old_sha=sha(old_api.read_bytes())
if old_sha!="f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca":raise ValueError("old V1 source mismatch")
release_parent=Path("/opt/lab02-services-v2");release_parent.mkdir(mode=0o755)
release=release_parent/"release-v2";release.mkdir(mode=0o755)
stage.mkdir(mode=0o700)
installed={}
for name in sorted(expected):
 if name.startswith("release-v2/"):
  destination=release/name.split("/",1)[1];mode=0o644
 else:
  destination=stage/({"units/lab02-api-v2.service":"lab02-api-v2.service","source-pins.json":"source-pins.json","manifest.json":"bundle-manifest.json"}[name]);mode=0o600
 fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 with os.fdopen(fd,"wb")as out:out.write(bodies[name])
 os.chown(destination,0,0);os.chmod(destination,mode)
 info=destination.lstat()
 if info.st_uid!=0 or info.st_gid!=0 or stat.S_IMODE(info.st_mode)!=mode or info.st_nlink!=1 or sha(destination.read_bytes())!=sha(bodies[name]):raise ValueError("staged file owner/mode/digest mismatch")
 installed[name]={"path":str(destination),"uid":info.st_uid,"gid":info.st_gid,"mode":oct(stat.S_IMODE(info.st_mode)),"sha256":sha(bodies[name])}
imports=r"""import json,sys;sys.path.insert(0,'/opt/lab02-services-v2/release-v2');import api_contract,corporate_api_v2,capture_observations_v2,authz_context,psycopg2,ldap3;print(json.dumps({'source_sha256':corporate_api_v2.source_hashes(),'base_imported':corporate_api_v2.load_base().SENSOR=='internal-api','dependencies_imported':['psycopg2','ldap3'],'bytecode_disabled':bool(sys.dont_write_bytecode)}))"""
imported=json.loads(command(["/usr/bin/python3","-B","-c",imports]))
if imported["source_sha256"]!=manifest["source_pins"]["producer_sources"] or not imported["base_imported"] or not imported["bytecode_disabled"]:raise ValueError("native import/source matrix mismatch")
verified=subprocess.run(["/usr/bin/systemd-analyze","verify",str(stage/"lab02-api-v2.service")],capture_output=True,timeout=20)
if verified.returncode:raise ValueError("staged unit verification failed; source retained without activation")
after=services()
if after!=baseline or sha(old_api.read_bytes())!=old_sha:raise ValueError("old service/source changed during staging")
if any(Path(name).exists() for name in new_paths[1:]):raise ValueError("forbidden config/log/unit destination appeared")
if list(release.glob("__pycache__")):raise ValueError("unexpected bytecode source write")
print(json.dumps({"status":"public_v2_source_staged_no_service_changes","stage":str(stage),"release":str(release),"preflight_sha256":p["preflight_sha256"],"bundle_manifest_sha256":p["manifest_sha256"],"files":installed,"imports":imported,"systemd_analyze_verify_returncode":verified.returncode,"systemd_analyze_verify_warning_present":bool(verified.stderr),"services_before":baseline,"services_after":after,"old_api_sha256_before":old_sha,"old_api_sha256_after":sha(old_api.read_bytes()),"unit_installed":False,"daemon_reloaded":False,"registry_or_credentials_installed":False,"services_started_stopped_enabled":False,"source_only":True}))
'''

PRESERVE_PREVARLIB = r'''
import hashlib,json,os,re,stat,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin)
if set(p)!={"timestamp","files","baseline","predecessor_receipt_sha256"}or not re.fullmatch(r"\d{8}T\d{6}Z",p["timestamp"]):raise ValueError("unexpected predecessor preservation scope")
source=Path("/opt/lab02-services-v2");target=Path("/opt/lab02-services-v2-source-pre-varlib-"+p["timestamp"])
def protected(path,mode):
 st=path.lstat()
 if path.resolve(strict=True)!=path or stat.S_ISLNK(st.st_mode)or st.st_uid!=0 or st.st_gid!=0 or stat.S_IMODE(st.st_mode)!=mode:raise ValueError("predecessor path ownership/canonical mismatch")
 return st
if os.geteuid()!=0 or Path("/etc/hostname").read_text().strip()!="INTERNAL":raise ValueError("wrong preservation target")
protected(Path("/opt"),0o755);protected(source,0o755);protected(source/"release-v2",0o755)
if source.parent!=Path("/opt")or target.parent!=Path("/opt")or target.exists()or target.is_symlink()or target.parent.resolve()!=Path("/opt"):raise ValueError("unsafe preservation destination")
expected={"api_contract.py","corporate_api_v2.py","capture_observations_v2.py","corporate_api_base.py","authz_context.py"}
if set(p["files"])!=expected or {x.name for x in source.iterdir()}!={"release-v2"}or {x.name for x in(source/"release-v2").iterdir()}!=expected:raise ValueError("unexpected predecessor file inventory")
for name,pin in p["files"].items():
 path=source/"release-v2"/name;st=protected(path,0o644)
 if not stat.S_ISREG(st.st_mode)or st.st_nlink!=1 or hashlib.sha256(path.read_bytes()).hexdigest()!=pin:raise ValueError("predecessor source differs from successful staging receipt")
if any(Path(name).exists()or Path(name).is_symlink()for name in("/etc/lab02-api-v2","/var/lib/lab02-api-v2","/var/log/lab02-api-v2","/etc/systemd/system/lab02-api-v2.service","/etc/systemd/system/lab02-api-v2.service.d")):raise ValueError("V2 config/state/unit already exists")
actual={}
for unit,prior in p["baseline"].items():
 r=subprocess.run(["/usr/bin/systemctl","show",unit,"--property="+",".join(prior),"--no-pager"],capture_output=True,timeout=5)
 if r.returncode:raise ValueError("read-only service inspection failed")
 actual[unit]=dict(line.split("=",1)for line in r.stdout.decode().splitlines()if"="in line)
if actual!=p["baseline"]or actual["lab02-api-v2.service"]["LoadState"]!="not-found"or actual["lab02-api-v2.service"]["ActiveState"]!="inactive":raise ValueError("service identities changed before preservation")
varlib=Path("/var/lib");st=varlib.lstat()
if varlib.resolve()!=varlib or stat.S_ISLNK(st.st_mode)or st.st_uid!=0 or st.st_mode&0o022:raise ValueError("new state parent is not protected")
os.rename(source,target)
if source.exists()or target.resolve()!=target:raise ValueError("predecessor rename verification failed")
after={name:hashlib.sha256((target/"release-v2"/name).read_bytes()).hexdigest()for name in expected}
if after!=p["files"]:raise ValueError("preserved predecessor checksum mismatch")
print(json.dumps({"status":"exact_public_source_predecessor_preserved_by_rename","source":str(source),"preserved":str(target),"files_sha256":after,"predecessor_receipt_sha256":p["predecessor_receipt_sha256"],"var_lib_mode":oct(stat.S_IMODE(st.st_mode)),"services_unchanged":True,"unit_config_state_created":False}))
'''


def helpers():
    directory = HERE.parent / "native-state-sensor"
    specification = importlib.util.spec_from_file_location("api_v2_existing_operator_helpers", directory / "operator_prepare_install.py")
    module = importlib.util.module_from_spec(specification)
    sys.path.insert(0, str(directory))
    try:specification.loader.exec_module(module)
    finally:sys.path.remove(str(directory))
    return module


def run(preflight_path, preflight_sha256, *, preserve_pre_varlib_receipt=None, predecessor_sha256=None):
    raw = Path(preflight_path).read_bytes()
    if contract.digest(raw) != preflight_sha256:
        raise ValueError("reviewed readonly preflight digest mismatch")
    preflight = contract.strict_json(raw)
    if preflight.get("kind") != "readonly_corporate_v2_rollout_preflight" or preflight.get("hostname") != "INTERNAL":
        raise ValueError("wrong reviewed preflight")
    baseline = {unit: {key: preflight["units"][unit][key] for key in UNIT_FIELDS} for unit in UNITS}
    predecessor = None
    if preserve_pre_varlib_receipt is not None:
        predecessor_raw = Path(preserve_pre_varlib_receipt).read_bytes()
        if contract.digest(predecessor_raw) != predecessor_sha256:
            raise ValueError("explicit predecessor receipt digest required")
        predecessor = contract.strict_json(predecessor_raw)
        if (predecessor.get("phase") != "native_public_source_staged_and_verified_no_service_changes"
                or predecessor["native"].get("status") != "public_v2_source_staged_no_service_changes"
                or predecessor["native"].get("services_after") != baseline):
            raise ValueError("successful exact predecessor proof required")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = BOOTSTRAP / ("api-v2-source-" + timestamp)
    staged = stage_release.stage(output)
    manifest_raw = (output / "manifest.json").read_bytes()
    names = set(staged["files_sha256"]) | {"manifest.json"}
    payload = {"timestamp": timestamp, "files": {name: base64.b64encode((output / name).read_bytes()).decode() for name in names},
               "manifest_sha256": contract.digest(manifest_raw), "baseline": baseline, "preflight_sha256": preflight_sha256}
    receipt = HERE / "validation" / ("api-v2-source-stage-" + timestamp + ".json")
    receipt.parent.mkdir(exist_ok=True)
    report = {"schema_version": 1, "kind": "api_v2_public_source_staging_no_service_changes", "timestamp_utc": timestamp,
              "phase": "local_public_source_bundle_ready", "local_bundle": str(output), "bundle_manifest_sha256": contract.digest(manifest_raw),
              "preflight_sha256": preflight_sha256, "agent_forwarding": False, "operator_private_key_copied": False}
    with receipt.open("x", encoding="utf-8") as stream:json.dump(report, stream, indent=2, sort_keys=True)
    helper = helpers()
    soc = helper.ssh_client(helper.GUEST_PINS)
    guest = helper.ssh_client(helper.GUEST_PINS)
    channel = None
    try:
        soc.connect("192.168.125.20", username="lab02", key_filename=str(helper.KEY), look_for_keys=False, allow_agent=False,
                    timeout=10, auth_timeout=10, banner_timeout=10)
        channel = soc.get_transport().open_channel("direct-tcpip", ("10.10.40.5", 22), ("192.168.125.1", 0), timeout=10)
        guest.connect("10.10.40.5", username="lab02", key_filename=str(helper.KEY), sock=channel, look_for_keys=False,
                      allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
        report["transport"] = {"route": ["192.168.125.20", "10.10.40.5"], "host_key_fingerprints": {
            "192.168.125.20": helper.fingerprint(soc), "10.10.40.5": helper.fingerprint(guest)}}
        if predecessor is not None:
            expected = {name.split("/", 1)[1]: item["sha256"] for name, item in predecessor["native"]["files"].items() if name.startswith("release-v2/")}
            migration = {"timestamp": timestamp, "files": expected, "baseline": baseline, "predecessor_receipt_sha256": predecessor_sha256}
            report["predecessor_preservation"] = helper.execute(guest, ["sudo", "-n", "/usr/bin/python3", "-B", "-c", PRESERVE_PREVARLIB], source=json.dumps(migration))
            report["phase"] = "predecessor_preserved_new_release_not_yet_staged"
            receipt.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        report["native"] = helper.execute(guest, ["sudo", "-n", "/usr/bin/python3", "-B", "-c", REMOTE],
                                            source=json.dumps(payload), timeout=50)
        report["phase"] = "native_public_source_staged_and_verified_no_service_changes"
    except Exception:
        report["phase"] = "staging_refused_or_partial_preserve_existing_paths"
        raise
    finally:
        guest.close()
        if channel is not None:channel.close()
        soc.close()
        receipt.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", type=Path, required=True);parser.add_argument("--preflight-sha256", required=True)
    parser.add_argument("--preserve-pre-varlib-receipt", type=Path);parser.add_argument("--predecessor-sha256")
    args = parser.parse_args()
    print(json.dumps({"receipt": str(run(args.preflight, args.preflight_sha256,
        preserve_pre_varlib_receipt=args.preserve_pre_varlib_receipt, predecessor_sha256=args.predecessor_sha256))}))


if __name__ == "__main__":main()
