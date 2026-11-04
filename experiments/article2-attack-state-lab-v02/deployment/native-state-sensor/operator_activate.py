"""Approved additive UID audit enrollment and start, no enable/probes/reboot.

Fixed two producers only. Rechecks pinned boundary/profile, manifest, identities
and business PIDs before mutation and over a fresh pinned transport after start.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from operator_prepare_install import HERE, KEY, GUEST_PINS, TARGETS, execute, fingerprint, ssh_client

HELPER = "/usr/local/libexec/lab02-guest-boundary-native-v1.py"
HELPER_SHA = "78ac88768df37d6ab2aed7bd4bb1de69f0f88b86cb2e53b33dd2143bf7b3bee0"

INSPECT = r'''
import hashlib,importlib.util,json,os,pwd,ssl,stat,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin);asset=p["asset"];role=asset.lower();helper=Path("/usr/local/libexec/lab02-guest-boundary-native-v1.py")
def run(argv):
 r=subprocess.run(argv,capture_output=True,text=True,timeout=10)
 if r.returncode:raise ValueError("fixed native activation read command failed: "+Path(argv[0]).name)
 return r.stdout
if hashlib.sha256(helper.read_bytes()).hexdigest()!=p["helper_sha256"]:raise ValueError("native boundary helper changed")
spec=importlib.util.spec_from_file_location("native_boundary_readonly",helper);boundary=importlib.util.module_from_spec(spec);sys.modules[spec.name]=boundary;spec.loader.exec_module(boundary)
profile=boundary.load_json(boundary.secure_file(Path("/etc/lab02/guest-boundary-native-v1/enrollment.json")))
policy=boundary.secure_file(Path("/etc/lab02/guest-boundary-native-v1/policy.nft"))
kernel=json.loads(run(["/usr/sbin/nft","-j","list","table","inet","lab02_"+role+"_filter"]))
fp=boundary.fingerprint(kernel,role)
if profile["role"]!=role or fp!=p["kernel_fingerprint"] or fp!=profile["kernel_fingerprint"] or hashlib.sha256(policy).hexdigest()!=p["candidate_batch_sha256"] or profile["batch_sha256"]!=p["candidate_batch_sha256"]:raise ValueError("actual native boundary/profile differs from reviewed migration")
verification=json.loads(run(["/usr/bin/python3","-I","-B",str(helper),"verify"]))
timers=run(["/usr/bin/systemctl","list-units","--all","--type=timer","--no-legend","--plain"])
if any("native" in line and ("active" in line.split() or "activating" in line.split()) for line in timers.splitlines()):raise ValueError("native migration rollback timer still pending")
stage=Path(p["stage"]);raw=(stage/"install-manifest.json").read_bytes()
if hashlib.sha256(raw).hexdigest()!=p["manifest_sha256"]:raise ValueError("role staging manifest pin changed")
manifest=json.loads(raw)
for relative,digest in manifest["files"].items():
 installed=Path("/"+relative)
 if hashlib.sha256(installed.read_bytes()).hexdigest()!=digest:raise ValueError("installed native file differs from exact reviewed private manifest")
u=pwd.getpwnam("lab02data")
if u.pw_uid!=62020 or u.pw_gid!=62020 or u.pw_shell!="/usr/sbin/nologin":raise ValueError("dedicated native identity changed")
business={}
units=["ssh.service","systemd-networkd.service","auditd.service"]+(["apache2.service"] if asset=="DMZ" else ["lab02-api.service","lab02-db.service","lab02-ldap.service","lab02-dns.service"])
for unit in units:
 data={}
 for line in run(["/usr/bin/systemctl","show",unit,"--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ExecMainStartTimestampMonotonic"]).splitlines():
  key,value=line.split("=",1);data[key]=value
 if data.get("LoadState")!="loaded" or data.get("ActiveState")!="active":raise ValueError("existing business/network/audit service is not active")
 business[unit]=data
data={}
for line in run(["/usr/bin/systemctl","show","lab02-data-agent.service","--property=LoadState,ActiveState,SubState,MainPID,UnitFileState,ControlGroup,User,Group,ExecMainStartTimestampMonotonic"]).splitlines():
 key,value=line.split("=",1);data[key]=value
audit={}
for line in run(["/usr/sbin/auditctl","-s"]).splitlines():
 fields=line.split(None,1)
 if len(fields)==2:audit[fields[0]]=fields[1]
rules=[line for line in run(["/usr/sbin/auditctl","-l"]).splitlines() if line.strip() and line!="No rules"]
if audit.get("enabled")!="1" or audit.get("lost")!="0" or audit.get("backlog")!="0":raise ValueError("native audit is locked/lost/backlogged")
address="10.10.10.10" if asset=="DMZ" else "10.10.30.10"
listeners=run(["/usr/bin/ss","-H","-ltnp","( sport = :9443 )"])
process=None
if p["expect_active"]:
 if data.get("ActiveState")!="active" or data.get("SubState")!="running" or data.get("UnitFileState")!="disabled" or data.get("User")!="lab02data" or data.get("Group")!="lab02data":raise ValueError("native service is not the exact running disabled account/unit")
 pid=int(data["MainPID"]);proc=Path("/proc")/str(pid);uid_line=next(line for line in (proc/"status").read_text().splitlines() if line.startswith("Uid:"))
 if set(uid_line.split()[1:])!={"62020"} or os.readlink(proc/"exe")!="/usr/bin/python3.12" or data["ControlGroup"] not in (proc/"cgroup").read_text():raise ValueError("native process UID/executable/cgroup differs")
 lines=[line for line in listeners.splitlines() if line.strip()]
 if len(lines)!=1 or address+":9443" not in lines[0] or "pid="+str(pid)+"," not in lines[0] or "0.0.0.0:9443" in listeners:raise ValueError("native listener is not only the exact data IP/PID")
 if len(rules)!=1 or "uid=62020" not in rules[0] or "lab02_native_uid" not in rules[0]:raise ValueError("audit rules are not precisely the single dedicated UID rule")
 process={"pid":pid,"exe":os.readlink(proc/"exe"),"uids":[int(v) for v in uid_line.split()[1:]],"cgroup":(proc/"cgroup").read_text().strip(),"commandline":[v.decode() for v in (proc/"cmdline").read_bytes().split(b"\0") if v]}
else:
 if listeners.strip() or data.get("ActiveState")!="inactive" or data.get("UnitFileState")!="disabled" or rules:raise ValueError("activation prerequisite changed: listener/unit/audit already active")
certificates={}
for name in ("server.crt","ca.crt","remote-client.crt"):
 path=Path("/etc/lab02-native")/name
 if path.exists():certificates[str(path)]=hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()
print(json.dumps({"asset_id":asset,"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"machine_id_sha256":hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest(),"boundary":{"helper_sha256":p["helper_sha256"],"kernel_fingerprint":fp,"candidate_batch_sha256":p["candidate_batch_sha256"],"verify":verification,"rollback_timers_inactive":True},"native_unit":data,"native_process":process,"native9443_listeners":listeners.strip().splitlines(),"audit_status":audit,"audit_rules":rules,"business":business,"public_certificate_der_sha256":certificates,"installed_role_manifest_sha256":p["manifest_sha256"]}))
'''


def run() -> Path:
    import paramiko
    install = json.loads((HERE / "validation/native-source-install-20261104T174421Z.json").read_text())
    migration_path = HERE.parent / "eve-ng-network/native-services-migration/validation"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = HERE / "validation" / ("native-audit-start-" + timestamp + ".json")
    report = {"schema_version": 1, "kind": "additive_owned_audit_and_native_start_no_probe_no_enable",
              "timestamp_utc": timestamp, "probes_sent": False, "service_enabled": False,
              "rebooted": False, "private_key_copied": False, "targets": {}}
    with path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
    key = paramiko.Ed25519Key.from_private_key_file(str(KEY))
    def connect(asset):
        soc = ssh_client(GUEST_PINS); guest = ssh_client(GUEST_PINS)
        soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False, allow_agent=False, timeout=10)
        channel = soc.get_transport().open_channel("direct-tcpip", (TARGETS[asset], 22), ("192.168.125.1", 0), timeout=10)
        guest.connect(TARGETS[asset], username="lab02", pkey=key, sock=channel, look_for_keys=False, allow_agent=False, timeout=10)
        return soc, guest
    for asset in TARGETS:
        migration = json.loads((migration_path / (asset.lower() + "-final-readonly-20261104.json")).read_text())
        target = install["targets"][asset]
        args = {"asset": asset, "helper_sha256": HELPER_SHA,
                "kernel_fingerprint": migration["verify"]["kernel_fingerprint"],
                "candidate_batch_sha256": migration["candidate_batch_sha256"],
                "stage": target["stage"], "manifest_sha256": target["reviewed_manifest_sha256"], "expect_active": False}
        soc, guest = connect(asset)
        try:
            before = execute(guest, ["sudo", "-n", "/usr/bin/python3", "-I", "-B", "-c", INSPECT], source=json.dumps(args))
            if before["boot_id"] != target["preflight"]["boot_id"] or before["machine_id_sha256"] != target["preflight"]["machine_id_sha256"]:
                raise ValueError("native activation target boot/machine changed")
            argv = ["sudo", "-n", "/usr/bin/python3", "-B", target["stage"] + "-installer.py", "--asset", asset,
                    "--stage", target["stage"], "--manifest-sha256", args["manifest_sha256"],
                    "--expected-boot-id", before["boot_id"], "--expected-machine-id-sha256", before["machine_id_sha256"], "--apply-audit"]
            enrolled = execute(guest, argv)
            if enrolled["status"] != "owned_audit_rule_added_no_listener" or not enrolled["audit_changed"] or enrolled["listener_started"]:
                raise ValueError("native audit stage did not add only the owned rule")
            report["targets"][asset] = {"before": before, "status": "owned_audit_enrolled_not_started"}
            path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
            execute(guest, ["sudo", "-n", "/usr/bin/python3", "-I", "-B", "-c",
                           'import json,subprocess;subprocess.run(["/usr/bin/systemd-analyze","verify","/etc/systemd/system/lab02-data-agent.service"],check=True,capture_output=True);subprocess.run(["/usr/bin/systemctl","start","lab02-data-agent.service"],check=True,capture_output=True);print(json.dumps({"only_owned_unit_start_requested":True,"enabled":False}))'])
        finally:
            guest.close(); soc.close()
        soc, guest = connect(asset)
        try:
            args["expect_active"] = True
            after = execute(guest, ["sudo", "-n", "/usr/bin/python3", "-I", "-B", "-c", INSPECT], source=json.dumps(args))
            if after["business"] != before["business"] or after["boundary"] != before["boundary"] or after["boot_id"] != before["boot_id"]:
                raise ValueError("business processes/native boundary/boot changed during owned activation")
            report["targets"][asset].update({"status": "fresh_pinned_native_running_disabled_audit_owned",
                                              "after": after, "fresh_ssh_public_fingerprint": fingerprint(guest)})
            path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        finally:
            guest.close(); soc.close()
    report["status"] = "both_owned_native_listeners_running_no_probes_no_enable"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return path
