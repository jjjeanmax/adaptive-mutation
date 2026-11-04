"""Approved two-fix service.py-only update; preserve first pilot/install history."""
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from operator_prepare_install import HERE, KEY, GUEST_PINS, TARGETS, execute, fingerprint, ssh_client

OLD_SHA = "4373cde145fd2f45e7f1bed0e921cab3528bf0d7fac362b8e2155a632c876337"

REMOTE = r'''
import base64,hashlib,importlib.util,json,os,re,stat,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin);asset=p["asset"];role=asset.lower();path=Path("/opt/lab02/native-state-sensor/service.py")
def command(argv):
 r=subprocess.run(argv,check=False,capture_output=True,text=True,timeout=10)
 if r.returncode:raise ValueError("fixed native update check failed")
 return r.stdout
def snapshot(expected):
 if Path("/proc/sys/kernel/random/boot_id").read_text().strip()!=p["boot_id"] or hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest()!=p["machine_id_sha256"]:raise ValueError("native update identity changed")
 s=path.lstat()
 if path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or s.st_gid!=0 or stat.S_IMODE(s.st_mode)!=0o644 or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:raise ValueError("native service source ownership/hash changed")
 helper=Path("/usr/local/libexec/lab02-guest-boundary-native-v1.py")
 if hashlib.sha256(helper.read_bytes()).hexdigest()!="78ac88768df37d6ab2aed7bd4bb1de69f0f88b86cb2e53b33dd2143bf7b3bee0":raise ValueError("boundary helper changed")
 spec=importlib.util.spec_from_file_location("native_update_readonly_boundary",helper);m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
 kernel=json.loads(command(["/usr/sbin/nft","-j","list","table","inet","lab02_"+role+"_filter"]))
 fp=m.fingerprint(kernel,role)
 if fp!=p["kernel_fingerprint"]:raise ValueError("native boundary changed")
 verify=json.loads(command(["/usr/bin/python3","-I","-B",str(helper),"verify"]))
 network=json.loads(command(["/usr/sbin/ip","-j","address","show"]))
 routes=json.loads(command(["/usr/sbin/ip","-j","route","show","table","all"]))
 business={}
 for unit in ["ssh.service","systemd-networkd.service","auditd.service"]+(["apache2.service"] if asset=="DMZ" else ["lab02-api.service","lab02-db.service","lab02-ldap.service","lab02-dns.service"]):
  properties=dict(line.split("=",1) for line in command(["/usr/bin/systemctl","show",unit,"--property=ActiveState,SubState,MainPID,InvocationID,ExecMainStartTimestampMonotonic"]).splitlines())
  if properties.get("ActiveState")!="active":raise ValueError("existing business service not active")
  business[unit]=properties
 native=dict(line.split("=",1) for line in command(["/usr/bin/systemctl","show","lab02-data-agent.service","--property=ActiveState,SubState,MainPID,UnitFileState,ControlGroup"]).splitlines())
 if native.get("ActiveState")!="active" or native.get("SubState")!="running" or native.get("UnitFileState")!="disabled":raise ValueError("native unit not active and disabled")
 pid=int(native["MainPID"]);proc=Path("/proc")/str(pid)
 if os.readlink(proc/"exe")!="/usr/bin/python3.12" or native["ControlGroup"] not in (proc/"cgroup").read_text() or set(next(line for line in (proc/"status").read_text().splitlines() if line.startswith("Uid:")).split()[1:])!={"62020"}:raise ValueError("native PID/exe/cgroup/UID mismatch")
 address="10.10.10.10" if asset=="DMZ" else "10.10.30.10"
 listeners=command(["/usr/bin/ss","-H","-ltnp","( sport = :9443 )"]).strip().splitlines()
 if len(listeners)!=1 or address+":9443" not in listeners[0] or "pid="+str(pid)+"," not in listeners[0]:raise ValueError("native data listener mismatch")
 established=command(["/usr/bin/ss","-H","-tn","state","established","( sport = :9443 or dport = :9443 )"])
 if established.strip():raise ValueError("native command session active during source update")
 return {"service_sha256":expected,"native_unit":native,"listeners":listeners,"business":business,"kernel_fingerprint":fp,"boundary_verify":verify,"network_sha256":hashlib.sha256(json.dumps(network,sort_keys=True).encode()).hexdigest(),"routes_sha256":hashlib.sha256(json.dumps(routes,sort_keys=True).encode()).hexdigest()}
before=snapshot(p["old_sha256"])
new=base64.b64decode(p["service_base64"],validate=True)
if hashlib.sha256(new).hexdigest()!=p["new_sha256"] or len(new)>65536:raise ValueError("new service digest/size mismatch")
if not re.fullmatch(r"\d{8}T\d{6}Z",p["timestamp"]):raise ValueError("source version identifier invalid")
backup=Path("/root/lab02-native-service-backup-"+p["timestamp"]+"-"+role);backup.mkdir(mode=0o700)
fd=os.open(backup/"service.py",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as stream:stream.write(path.read_bytes());stream.flush();os.fsync(stream.fileno())
temporary=path.parent/(".service.py."+p["timestamp"]+".new")
fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as stream:stream.write(new);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),0o644)
os.replace(temporary,path)
version={"schema_version":1,"asset_id":asset,"old_service_sha256":p["old_sha256"],"new_service_sha256":p["new_sha256"],"original_role_install_manifest_sha256":p["original_manifest_sha256"],"original_manifest_preserved":True,"private_old_source_backup":str(backup),"fixes":["native_journal_final_field_LF","blocking_kernel_connect_under_3s_SO_SNDTIMEO"],"first_pilot_preserved":True}
record=Path("/etc/lab02-native")/("source-version-"+p["timestamp"]+".json")
fd=os.open(record,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"w") as stream:json.dump(version,stream,sort_keys=True);stream.write("\n")
command(["/usr/bin/systemctl","restart","lab02-data-agent.service"])
after=snapshot(p["new_sha256"])
for key in ("business","kernel_fingerprint","boundary_verify","network_sha256","routes_sha256"):
 if before[key]!=after[key]:raise ValueError("business/network/boundary changed during native-only source restart")
if before["native_unit"]["MainPID"]==after["native_unit"]["MainPID"]:raise ValueError("native source restart did not produce a new process")
print(json.dumps({"asset_id":asset,"status":"owned_service_only_updated_and_restarted_disabled","version":version,"version_record":str(record),"before":before,"after":after,"ca_rotated":False,"other_business_restarted":False,"enabled":False}))
'''


def run():
    import paramiko
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    history = json.loads((HERE / "validation/native-source-install-20261104T174421Z.json").read_text())
    migration = HERE.parent / "eve-ng-network/native-services-migration/validation"
    code = (HERE / "service.py").read_bytes()
    new_sha = hashlib.sha256(code).hexdigest()
    report = {"schema_version": 1, "kind": "native_service_two_fix_versioned_update_not_benchmark",
              "old_service_sha256": OLD_SHA, "new_service_sha256": new_sha,
              "original_install_manifest_preserved": True, "first_actual_pilot_preserved": True,
              "ca_rotated": False, "enabled": False, "targets": {}}
    path = HERE / "validation" / ("native-service-two-fix-update-" + timestamp + ".json")
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    key = paramiko.Ed25519Key.from_private_key_file(str(KEY))
    soc = ssh_client(GUEST_PINS)
    try:
        soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False, allow_agent=False, timeout=10)
        for asset, ip in TARGETS.items():
            ch = soc.get_transport().open_channel("direct-tcpip", (ip, 22), ("192.168.125.1", 0), timeout=10)
            guest = ssh_client(GUEST_PINS)
            try:
                guest.connect(ip, username="lab02", pkey=key, sock=ch, look_for_keys=False, allow_agent=False, timeout=10)
                old = history["targets"][asset]
                boundary = json.loads((migration / (asset.lower() + "-final-readonly-20261104.json")).read_text())
                payload = {"asset": asset, "timestamp": timestamp, "old_sha256": OLD_SHA, "new_sha256": new_sha,
                           "service_base64": base64.b64encode(code).decode(),
                           "boot_id": old["preflight"]["boot_id"], "machine_id_sha256": old["preflight"]["machine_id_sha256"],
                           "original_manifest_sha256": old["reviewed_manifest_sha256"],
                           "kernel_fingerprint": boundary["verify"]["kernel_fingerprint"]}
                result = execute(guest, ["sudo", "-n", "/usr/bin/python3", "-I", "-B", "-c", REMOTE], source=json.dumps(payload), timeout=40)
                report["targets"][asset] = result
                path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
            finally:
                guest.close(); ch.close()
    finally:
        soc.close()
    return path
