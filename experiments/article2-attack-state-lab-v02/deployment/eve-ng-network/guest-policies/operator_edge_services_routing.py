"""Operator-only, fixed EDGE guest routing rollout with a 90-second rollback.

No EVE-host connection, nft mutation, route mutation, or image mutation. The
native firewall/route receipt and both strict SSH pin sets are prerequisites.
Runtime receipts are diagnostics, never estimator observations or labels.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shlex

import paramiko

HERE = Path(__file__).resolve().parent
PINS = r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts"
KEY = r"C:\Users\prizrak\.ssh\lab02-eve-management"
BATCH_SHA = "de0b6bbb8da43d384bbebf8cd347a84da9925b697c2c3723892d2b5672ea76dd"
OLD = b"net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n"
ROLE_FILE = "/etc/sysctl.d/99-lab02-role.conf"
EXPECTED = {
    "mgmt": ("52:54:20:02:03:00", "10.10.40.1"),
    "ext": ("52:54:20:02:03:01", "198.18.0.1"),
    "dmz": ("52:54:20:02:03:02", "10.10.10.1"),
    "users": ("52:54:20:02:03:03", "10.10.20.1"),
    "servers": ("52:54:20:02:03:04", "10.10.30.1"),
    "soc": ("52:54:20:02:03:05", "10.10.50.1"),
}


def assignments(text):
    values = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            key, value = line.split("=", 1)
            if any(key == old_key for old_key, _ in values):
                raise ValueError("Duplicate sysctl key: " + key)
            values.append((key, value))
    expected = [("net.ipv4.ip_forward", "1")]
    for scope in ("all", "default", *EXPECTED):
        expected.extend((f"net.ipv4.conf.{scope}.{key}", value) for key, value in (
            ("accept_redirects", "0"), ("send_redirects", "0"),
            ("accept_source_route", "0"), ("rp_filter", "1"),
            ("arp_ignore", "1"), ("arp_announce", "2")))
        expected.extend((f"net.ipv6.conf.{scope}.{key}", "0") for key in (
            "forwarding", "accept_ra", "accept_redirects"))
    if values != expected:
        raise ValueError("Source must set forwarding first, then every explicit scope restriction")
    return values


def normalized(value):
    if isinstance(value, dict):
        return {key: ({} if key == "counter" else normalized(item))
                for key, item in value.items() if key not in ("metainfo", "handle")}
    if isinstance(value, list):
        return [normalized(item) for item in value if not (isinstance(item, dict) and "metainfo" in item)]
    return value


def digest(value):
    return hashlib.sha256(json.dumps(normalized(value), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# This constant is executed only in the pinned EDGE guest with sudo, with one
# JSON request on stdin. Its fixed operations are intentionally not a generic
# remote command, firewall or sysctl editor.
REMOTE = r'''
import base64,hashlib,json,os,stat,subprocess,sys,tempfile,time
from pathlib import Path
p=json.load(sys.stdin)
def run(argv):
 r=subprocess.run(argv,text=True,capture_output=True,check=True,timeout=15)
 return r.stdout
def norm(v):
 if isinstance(v,dict): return {k:({} if k=='counter' else norm(x)) for k,x in v.items() if k not in ('metainfo','handle')}
 if isinstance(v,list): return [norm(x) for x in v if not(isinstance(x,dict) and 'metainfo' in x)]
 return v
def digest(v): return hashlib.sha256(json.dumps(norm(v),sort_keys=True,separators=(',',':')).encode()).hexdigest()
def sha(data): return hashlib.sha256(data).hexdigest()
def sys_path(k): return Path('/proc/sys/'+k.replace('.','/'))
def owned_file():
 f=Path(p['role_file']); s=f.lstat()
 assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1, 'role file is not a single root-owned regular file'
 return f
def collect():
 assert os.geteuid()==0 and run(['hostname']).strip()=='EDGE', 'target identity'
 boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 assert boot==p['boot_id'], 'guest boot changed since approved receipt'
 addresses=json.loads(run(['ip','-j','address','show']))
 actual={a['ifname']:a for a in addresses if a['ifname']!='lo'}
 assert set(actual)==set(p['interfaces']), 'unexpected interface names'
 for name,(mac,ip) in p['interfaces'].items():
  a=actual[name]
  assert a['address'].lower()==mac and 'UP' in a['flags'], 'interface MAC/state '+name
  assert [(x['family'],x['local'],x['prefixlen']) for x in a['addr_info']]==[('inet',ip,24),('inet6',p['observed_link_local'][name],64)], 'extra/missing IP '+name
  assert a['addr_info'][1]['scope']=='link', 'IPv6 address is not link-local '+name
 routes=json.loads(run(['ip','-j','-4','route','show','table','main']))
 assert norm(routes)==p['routes'], 'routes differ from approved connected-only receipt'
 assert not run(['ip','-4','route','show','default']).strip(), 'IPv4 default route'
 assert not run(['ip','-6','route','show','default']).strip(), 'IPv6 default route'
 rules=run(['ip','-4','rule','show'])
 assert rules==p['rules'], 'IPv4 policy routing changed'
 tables=json.loads(run(['nft','-j','list','tables']))
 assert [(x['table']['family'],x['table']['name']) for x in tables['nftables'] if 'table'in x]==[('inet','lab02_edge_filter')], 'unknown firewall tables'
 table=json.loads(run(['nft','-j','list','table','inet','lab02_edge_filter']))
 table_sha=digest(table)
 assert table_sha==p['filter_sha256'], 'active firewall semantics changed'
 batch_files=[]
 for f in Path(p['batch_directory']).glob('*.nft'):
  if f.is_file() and not f.is_symlink() and sha(f.read_bytes())==p['batch_sha256']: batch_files.append(str(f))
 assert batch_files, 'approved native-checked firewall source batch missing'
 values={k:sys_path(k).read_text().strip() for k,v in p['assignments']}
 return {'hostname':'EDGE','boot_id':boot,'addresses':addresses,'routes':routes,'ip_rules':rules,
  'filter_semantics_sha256':table_sha,'approved_batch_sha256':p['batch_sha256'],
  'matching_batch_files':batch_files,'runtime_values':values,'role_file_sha256':sha(owned_file().read_bytes())}
def check_new(current):
 assert current['role_file_sha256']==p['new_sha256'], 'new role file bytes changed'
 assert current['runtime_values']==dict(p['assignments']), 'sysctl readback differs'
if p['action']=='apply':
 before=collect()
 old=base64.b64decode(p['old_base64']); new=base64.b64decode(p['new_base64'])
 assert owned_file().read_bytes()==old, 'owned old file exact-byte guard failed'
 assert before['runtime_values']['net.ipv4.ip_forward']=='0', 'IPv4 forwarding already enabled'
 assert before['runtime_values']['net.ipv6.conf.all.forwarding']=='0', 'IPv6 forwarding already enabled'
 d=Path(p['backup_directory']); d.mkdir(mode=0o700)
 def save(name,data):
  f=d/name; f.write_bytes(data); f.chmod(0o600)
 save('99-lab02-role.conf.before',old)
 save('runtime-before.json',json.dumps(before,indent=2).encode())
 # Rollback modifies only the owned file if it still contains this candidate,
 # and always closes IPv4 forwarding. It never restores weak IPv4 defaults.
 rollback="""import hashlib,json,os,tempfile,time
from pathlib import Path
d=Path(BACKUP)
f=Path(ROLE)
restored=False
try:
 if not f.is_symlink() and f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest()==NEW_SHA:
  old=(d/'99-lab02-role.conf.before').read_bytes()
  fd,tmp=tempfile.mkstemp(prefix='.lab02-rollback-',dir=str(f.parent))
  with os.fdopen(fd,'wb') as s:s.write(old);s.flush();os.fsync(s.fileno())
  os.chmod(tmp,0o644);os.replace(tmp,f);restored=True
finally:
 Path('/proc/sys/net/ipv4/ip_forward').write_text('0\\n')
(d/'rollback-result.json').write_text(json.dumps({'rolled_back_at_epoch':time.time(),'file_restored':restored,'ipv4_forwarding':'0'}))
"""
 rollback=rollback.replace('BACKUP',repr(str(d))).replace('ROLE',repr(p['role_file'])).replace('NEW_SHA',repr(p['new_sha256']))
 save('rollback.py',rollback.encode())
 start=run(['systemd-run','--unit='+p['timer_unit'],'--on-active=90s','--timer-property=AccuracySec=1s','/usr/bin/python3',str(d/'rollback.py')])
 assert run(['systemctl','is-active',p['timer_unit']+'.timer']).strip()=='active', 'rollback timer inactive'
 assert owned_file().read_bytes()==old, 'old file changed before atomic replacement'
 fd,tmp=tempfile.mkstemp(prefix='.lab02-edge-routing-',dir=str(owned_file().parent))
 with os.fdopen(fd,'wb') as s:s.write(new);s.flush();os.fsync(s.fileno())
 os.chmod(tmp,0o644);os.replace(tmp,p['role_file'])
 applied=run(['sysctl','-p',p['role_file']])
 after=collect();check_new(after)
 result={'status':'pending_fresh_pinned_ssh','before':before,'after':after,'apply_output':applied,
  'rollback_timer':p['timer_unit']+'.timer','backup_directory':str(d),'pending_epoch':time.time()}
 save('pending.json',json.dumps(result,indent=2).encode())
elif p['action']=='confirm':
 d=Path(p['backup_directory']); pending=json.loads((d/'pending.json').read_text())
 assert time.time()-pending['pending_epoch']<65, 'fresh confirmation exceeded safe timer margin'
 assert not(d/'rollback-result.json').exists(), 'rollback already executed'
 current=collect();check_new(current)
 assert run(['systemctl','is-active',p['timer_unit']+'.timer']).strip()=='active', 'timer not active before confirmation'
 run(['systemctl','stop',p['timer_unit']+'.timer'])
 active=subprocess.run(['systemctl','is-active',p['timer_unit']+'.timer'],capture_output=True,text=True,timeout=10)
 assert active.stdout.strip()=='inactive', 'timer cancellation not confirmed'
 final=collect();check_new(final)
 result={'status':'fresh_pinned_ssh_and_all_runtime_checks_passed','final':final,
  'rollback_timer_state':active.stdout.strip(),'rollback_executed':(d/'rollback-result.json').exists(),
  'backup_directory':str(d)}
 assert result['rollback_executed'] is False, 'rollback ran during confirmation'
 (d/'confirmed.json').write_text(json.dumps(result,indent=2));(d/'confirmed.json').chmod(0o600)
else: raise ValueError('unknown fixed rollout action')
print(json.dumps(result))
'''


def connect_edge():
    key = paramiko.Ed25519Key.from_private_key_file(KEY)
    soc = paramiko.SSHClient(); soc.load_host_keys(PINS)
    soc.set_missing_host_key_policy(paramiko.RejectPolicy())
    soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False,
                allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
    try:
        channel = soc.get_transport().open_channel("direct-tcpip", ("10.10.40.1", 22), ("192.168.125.1", 0), timeout=10)
        edge = paramiko.SSHClient(); edge.load_host_keys(PINS)
        edge.set_missing_host_key_policy(paramiko.RejectPolicy())
        edge.connect("10.10.40.1", username="lab02", pkey=key, sock=channel,
                     look_for_keys=False, allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
        return soc, edge
    except Exception:
        soc.close()
        raise


def fingerprint(connection):
    return "SHA256:" + base64.b64encode(hashlib.sha256(
        connection.get_transport().get_remote_server_key().asbytes()).digest()).decode().rstrip("=")


def request(edge, payload):
    stdin, stdout, stderr = edge.exec_command(shlex.join(["sudo", "-n", "python3", "-c", REMOTE]), timeout=40)
    stdin.write(json.dumps(payload)); stdin.channel.shutdown_write()
    out, err = stdout.read().decode(), stderr.read().decode()
    code = stdout.channel.recv_exit_status()
    if code:
        raise RuntimeError(json.dumps({"returncode": code, "stdout": out, "stderr": err}))
    return json.loads(out)


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report = {"kind": "operator_edge_routing_diagnostics_not_model_input", "status": "not_applied",
              "scope": "EDGE guest only; no host/nft/route/NAT/image mutation"}
    try:
        source = HERE / "99-edge-services-routing.conf"
        new = source.read_bytes()
        assert b"\r" not in new, "source must have native Linux newlines"
        values = assignments(new.decode())
        receipt = json.loads((HERE / "edge-routing-preflight-20261104.json").read_text())
        native = json.loads((HERE / "edge-native-preflight-20261104.json").read_text())
        approved = json.loads((HERE / "edge-live-boundary-20261104.json").read_text())
        assert receipt["files"] == {ROLE_FILE: OLD.decode()}
        assert approved["batch_sha256"] == native["batch_sha256"] == BATCH_SHA
        payload = {"action": "apply", "role_file": ROLE_FILE, "interfaces": EXPECTED,
                   "observed_link_local": {name: "fe80::5054:20ff:fe02:30" + str(index)
                                            for index, name in enumerate(EXPECTED)},
                   "boot_id": approved["confirmation"]["pending"]["boot_id"],
                   "assignments": values, "routes": normalized(json.loads(receipt["routes"]["out"])),
                   "rules": native["ip_rules"], "filter_sha256": digest(json.loads(receipt["table"]["out"])),
                   "batch_directory": native["directory"], "batch_sha256": BATCH_SHA,
                   "old_base64": base64.b64encode(OLD).decode(), "new_base64": base64.b64encode(new).decode(),
                   "new_sha256": hashlib.sha256(new).hexdigest(),
                   "backup_directory": "/root/lab02-edge-routing-" + stamp,
                   "timer_unit": "lab02-edge-routing-rollback-" + stamp.lower()}
        report["source_sha256"] = {source.name: hashlib.sha256(new).hexdigest(),
                                    Path(__file__).name: hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        report["expected_filter_semantics_sha256"] = payload["filter_sha256"]
        soc, edge = connect_edge()
        try:
            report["soc_host_key"] = fingerprint(soc); report["edge_host_key"] = fingerprint(edge)
            report["pending"] = request(edge, payload)
            report["status"] = "applied_awaiting_fresh_ssh_rollback_armed"
        finally:
            edge.close(); soc.close()
        # Entirely new SOC and EDGE SSH transports. No keepalive socket reused.
        fresh_soc, fresh_edge = connect_edge()
        try:
            assert fingerprint(fresh_soc) == report["soc_host_key"]
            assert fingerprint(fresh_edge) == report["edge_host_key"]
            payload["action"] = "confirm"
            report["confirmation"] = request(fresh_edge, payload)
            report["status"] = "edge_services_routing_v1_applied_and_fresh_ssh_confirmed"
        finally:
            fresh_edge.close(); fresh_soc.close()
        report["limitations"] = ["Point-in-time configuration and management connectivity proof; no reboot proof.",
                                 "No benign corpus or attack effectiveness measurement is asserted."]
    except Exception as error:
        report["error"] = str(error)
        report["status"] = "failed_leave_90s_rollback_armed_if_staged"
    finally:
        report["recorded_at_utc"] = datetime.now(timezone.utc).isoformat()
        path = HERE / ("edge-services-routing-live-" + stamp + ".json")
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"report": str(path), "status": report["status"], "error": report.get("error")}))
    if report["status"].startswith("failed"):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
