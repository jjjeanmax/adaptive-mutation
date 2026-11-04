"""Explicit fixed read-only native preflight through the pinned SOC jump host.

Windows private key is loaded in memory only. No agent/key forwarding, guest
writes, listener, audit mutation, service action or network-policy mutation.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shlex
import time

PINS = Path(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts")
KEY = Path(r"C:\Users\prizrak\.ssh\lab02-eve-management")
TARGETS = {"DMZ": "10.10.40.4", "INTERNAL": "10.10.40.5"}

REMOTE = r'''
import hashlib,json,os,pwd,grp,shutil,stat,subprocess,sys,time
from pathlib import Path
def command(argv,maximum=65536):
 try:
  value=subprocess.run(argv,check=False,capture_output=True,text=True,timeout=5,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C"})
  return {"returncode":value.returncode,"stdout":value.stdout[:maximum],"stderr_present":bool(value.stderr)}
 except (OSError,subprocess.TimeoutExpired):return {"returncode":None,"stdout":"","stderr_present":True}
def lookup(kind,value):
 result=command(["/usr/bin/getent",kind,str(value)])
 fields=result["stdout"].strip().split(":")
 answer={"present":result["returncode"]==0,"returncode":result["returncode"]}
 if answer["present"]:
  answer.update({"name":fields[0],"id":int(fields[2])})
  if kind=="passwd":answer.update({"gid":int(fields[3]),"shell":fields[-1],"home":fields[-2]})
  else:answer["member_count"]=len([v for v in fields[-1].split(",") if v])
 return answer
def metadata(path):
 p=Path(path)
 try:
  s=p.lstat()
  return {"exists":True,"symlink":p.is_symlink(),"type":"directory" if stat.S_ISDIR(s.st_mode) else "regular" if stat.S_ISREG(s.st_mode) else "other","uid":s.st_uid,"gid":s.st_gid,"mode":oct(stat.S_IMODE(s.st_mode)),"bytes":s.st_size,"root_owned":s.st_uid==0,"group_or_other_writable":bool(s.st_mode&0o022)}
 except FileNotFoundError:return {"exists":False}
report={"read_only":True,"euid":os.geteuid(),"hostname":os.uname().nodename,"kernel":os.uname().release,"architecture":os.uname().machine,"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"machine_id_sha256":hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest(),"python_realpath":os.path.realpath(sys.executable),"clock_ticks":os.sysconf("SC_CLK_TCK"),"native_epoch":time.time(),"native_monotonic_ns":time.monotonic_ns()}
report["account"]={"name":lookup("passwd","lab02data"),"group":lookup("group","lab02data"),"uid_candidates":{str(v):lookup("passwd",v) for v in (62020,62021,62120)},"gid_candidates":{str(v):lookup("group",v) for v in (62020,62021,62120)}}
report["paths"]={path:metadata(path) for path in ("/opt/lab02","/opt/lab02/native-state-sensor","/etc/lab02-native","/srv/lab02-native","/etc/systemd/system/lab02-data-agent.service","/etc/audit/rules.d","/etc/audit/rules.d/73-lab02-native.rules","/var/log/audit/audit.log")}
status=command(["/usr/sbin/auditctl","-s"])
fields={}
for line in status["stdout"].splitlines():
 values=line.split(None,1)
 if len(values)==2:fields[values[0]]=values[1]
report["audit_status"]={"returncode":status["returncode"],"fields":fields,"stderr_present":status["stderr_present"]}
rules=command(["/usr/sbin/auditctl","-l"],262144)
rule_lines=[line for line in rules["stdout"].splitlines() if line.strip() and line!="No rules"]
report["audit_rules"]={"returncode":rules["returncode"],"count":len(rule_lines),"sha256":hashlib.sha256(rules["stdout"].encode()).hexdigest(),"owned_native_rules":[line for line in rule_lines if "lab02_native_uid" in line or "uid=62020" in line],"stderr_present":rules["stderr_present"]}
report["auditd_version"]=command(["/usr/sbin/auditd","-v"],2048)
report["auditd_package"]=command(["/usr/bin/dpkg-query","-W","-f=${Version}","auditd"],2048)
report["auditd_systemd"]=command(["/usr/bin/systemctl","show","auditd.service","--property=LoadState,ActiveState,SubState,FragmentPath,UnitFileState,MainPID,Result"],4096)
report["systemd_version"]=command(["/usr/bin/systemctl","--version"],2048)
report["native_unit"]=command(["/usr/bin/systemctl","show","lab02-data-agent.service","--property=LoadState,ActiveState,SubState,FragmentPath,MainPID,Result"],4096)
report["port9443_listeners"]=command(["/usr/bin/ss","-H","-ltn","( sport = :9443 )"],4096)
report["interface_addresses"]=command(["/usr/sbin/ip","-j","-4","address","show"],16384)
report["kernel_audit_config"]={}
config=Path("/boot/config-"+os.uname().release)
if config.is_file():
 for line in config.read_text().splitlines():
  if line.startswith(("CONFIG_AUDIT=","CONFIG_AUDITSYSCALL=","CONFIG_AUDIT_COMPAT_GENERIC=","CONFIG_SECURITY=","CONFIG_SECURITYFS=")):
   k,v=line.split("=",1);report["kernel_audit_config"][k]=v
report["kernel_audit_cmdline"]=[item for item in Path("/proc/cmdline").read_text().split() if item.startswith(("audit=","audit_backlog_limit=","audit_backlog_wait_time="))]
report["auditd_log_config"]={}
config=Path("/etc/audit/auditd.conf")
if config.is_file():
 for line in config.read_text().splitlines():
  if "=" in line and not line.lstrip().startswith("#"):
   k,v=[part.strip() for part in line.split("=",1)]
   if k in {"log_file","write_logs","log_format","flush","name_format","max_log_file_action"}:report["auditd_log_config"][k]=v
print(json.dumps(report,sort_keys=True,allow_nan=False))
'''

CLOCK = 'import json,time;from pathlib import Path;print(json.dumps({"native_epoch":time.time(),"native_monotonic_ns":time.monotonic_ns(),"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip()}))'


def reference_time() -> float:
    import ctypes
    value = ctypes.c_uint64()
    function = ctypes.windll.kernel32.GetSystemTimePreciseAsFileTime
    function.argtypes = [ctypes.POINTER(ctypes.c_uint64)]
    function.restype = None
    function(ctypes.byref(value))
    return (value.value * 100 - 11644473600000000000) / 1e9


def fingerprint(client) -> str:
    public = client.get_transport().get_remote_server_key().asbytes()
    return "SHA256:" + base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip("=")


def run() -> dict:
    import paramiko
    def client():
        result = paramiko.SSHClient()
        result.load_host_keys(str(PINS))
        result.set_missing_host_key_policy(paramiko.RejectPolicy())
        return result
    key = paramiko.Ed25519Key.from_private_key_file(str(KEY))
    soc = client()
    report = {"schema_version": 1, "kind": "read_only_native_preflight_not_estimator_input",
              "captured_at_utc": datetime.now(timezone.utc).isoformat(), "private_key_copied": False,
              "agent_forwarding": False, "mutations": [], "targets": {}}
    try:
        soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False, allow_agent=False,
                    timeout=10, auth_timeout=10, banner_timeout=10)
        report["soc_ssh_public_fingerprint"] = fingerprint(soc)
        for asset, ip in TARGETS.items():
            channel = soc.get_transport().open_channel("direct-tcpip", (ip, 22), ("192.168.125.1", 0), timeout=10)
            guest = client()
            try:
                guest.connect(ip, username="lab02", pkey=key, sock=channel, look_for_keys=False, allow_agent=False,
                              timeout=10, auth_timeout=10, banner_timeout=10)
                stdin, stdout, stderr = guest.exec_command("sudo -n /usr/bin/python3 -", timeout=50)
                stdin.write(REMOTE)
                stdin.channel.shutdown_write()
                raw = stdout.read(128 * 1024)
                error = stderr.read(4096)
                status = stdout.channel.recv_exit_status()
                if status != 0 or error or len(raw) >= 128 * 1024:
                    raise RuntimeError(f"{asset}: fixed read-only preflight failed (exit={status}, stderr={bool(error)})")
                native = json.loads(raw)
                native["ssh_public_fingerprint"] = fingerprint(guest)
                before = reference_time()
                _, stdout, stderr = guest.exec_command(shlex.join(["/usr/bin/python3", "-c", CLOCK]), timeout=10)
                clock_raw = stdout.read(4096)
                clock_error = stderr.read(4096)
                code = stdout.channel.recv_exit_status()
                after = reference_time()
                if code or clock_error:
                    raise RuntimeError(f"{asset}: read-only clock query failed")
                native["clock_query"] = {"reference_before_epoch": before, "reference_after_epoch": after,
                                         "native": json.loads(clock_raw), "classification": "preflight_only_not_run_calibration"}
                report["targets"][asset] = native
            finally:
                guest.close()
                channel.close()
    finally:
        soc.close()
    common = [uid for uid in (62020, 62021, 62120) if all(
        node["account"]["uid_candidates"][str(uid)]["returncode"] == 2
        and node["account"]["gid_candidates"][str(uid)]["returncode"] == 2 for node in report["targets"].values())]
    report["proposed_dedicated_uid_gid"] = common[0] if common else None
    report["name_available_on_both"] = all(node["account"]["name"]["returncode"] == 2
                                             and node["account"]["group"]["returncode"] == 2 for node in report["targets"].values())
    return report


if __name__ == "__main__":
    output = Path(__file__).with_name("validation")
    output.mkdir(exist_ok=True)
    result = run()
    path = output / ("read-only-native-preflight-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".json")
    with path.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True, ensure_ascii=True)
        stream.write("\n")
    print(json.dumps({"receipt": str(path), "read_only": True,
                      "proposed_uid_gid": result["proposed_dedicated_uid_gid"],
                      "name_available_on_both": result["name_available_on_both"]}))
