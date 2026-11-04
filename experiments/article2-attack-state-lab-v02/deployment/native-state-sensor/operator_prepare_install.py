"""Explicit approved native preparation/install, never audit/start/enable.

Import does nothing. EVE root password is supplied ephemerally by the operator;
no secret belongs in this source, argv, receipt, log or an environment file.
Only each fixed role's subtree is relayed in memory through the pinned SOC.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shlex

from install_guest import specifications

HERE = Path(__file__).resolve().parent
EVE_PINS = Path(r"F:\Recherche\EVE-NG\bootstrap\known_hosts")
GUEST_PINS = Path(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts")
KEY = Path(r"C:\Users\prizrak\.ssh\lab02-eve-management")
TARGETS = {"DMZ": "10.10.40.4", "INTERNAL": "10.10.40.5"}
SOURCES = ("contract.py", "service.py", "evidence.py", "collector.py", "lab02-data-agent.service", "prepare_credentials.py")

STAGE = r'''
import base64,hashlib,json,os,re,sys
from pathlib import Path
p=json.load(sys.stdin);asset=p["asset"]
if asset not in {"DMZ","INTERNAL"}:raise ValueError("unknown native role")
if not re.fullmatch(r"/root/lab02-native-stage-\d{8}T\d{6}Z-(dmz|internal)",p["stage"]):raise ValueError("unexpected native staging path")
if not p["stage"].endswith("-"+asset.lower()):raise ValueError("native stage role mismatch")
expected={"opt/lab02/native-state-sensor/"+name for name in ("contract.py","service.py","evidence.py","collector.py")}
expected|={"etc/systemd/system/lab02-data-agent.service","etc/lab02-native/config.json","etc/lab02-native/server.crt","etc/lab02-native/server.key","etc/lab02-native/ca.crt","srv/lab02-native/fixture.bin","install-manifest.json"}
if asset=="DMZ":expected|={"etc/lab02-native/remote-client.crt","etc/lab02-native/remote-client.key"}
if set(p["files"])!=expected:raise ValueError("unexpected role files, no operator/CA-private/other-role material allowed")
stage=Path(p["stage"]);stage.mkdir(mode=0o700)
for name,encoded in p["files"].items():
 path=stage/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 content=base64.b64decode(encoded,validate=True)
 if len(content)>131072:raise ValueError("native stage byte limit")
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as stream:stream.write(content)
if hashlib.sha256((stage/"install-manifest.json").read_bytes()).hexdigest()!=p["manifest_sha256"]:raise ValueError("native staging manifest pin mismatch")
installer=stage.parent/(stage.name+"-installer.py")
fd=os.open(installer,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as stream:stream.write(base64.b64decode(p["installer"],validate=True))
print(json.dumps({"asset_id":asset,"stage":str(stage),"installer":str(installer),"manifest_sha256":p["manifest_sha256"],"files_count":len(expected),"listener_started":False,"audit_changed":False}))
'''


def ssh_client(pins: Path):
    import paramiko
    client = paramiko.SSHClient()
    client.load_host_keys(str(pins))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    return client


def fingerprint(client) -> str:
    public = client.get_transport().get_remote_server_key().asbytes()
    return "SHA256:" + base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip("=")


def execute(client, argv: list[str], *, source: str | None = None, timeout=30) -> dict:
    stdin, stdout, stderr = client.exec_command(shlex.join(argv), timeout=timeout)
    if source is not None:
        stdin.write(source); stdin.channel.shutdown_write()
    raw = stdout.read(262144)
    error = stderr.read(65536)
    status = stdout.channel.recv_exit_status()
    if status or error or len(raw) >= 262144:
        raise ValueError(f"fixed native stage failed (exit={status}, stderr={bool(error)})")
    return json.loads(raw)


def run(eve_password: str) -> Path:
    import paramiko
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    source_dir = "/root/lab02-native-source-" + timestamp
    bundle = "/root/lab02-native-private-" + timestamp
    report = {"schema_version": 1, "kind": "native_preparation_and_install_no_listener_no_audit",
              "timestamp_utc": timestamp, "ca_private_key_exported": False,
              "operator_private_key_copied": False, "agent_forwarding": False,
              "listener_started": False, "service_enabled": False, "audit_changed": False,
              "source_sha256": {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in SOURCES},
              "installer_sha256": hashlib.sha256((HERE / "install_guest.py").read_bytes()).hexdigest(),
              "targets": {}}
    output = HERE / "validation" / ("native-source-install-" + timestamp + ".json")
    with output.open("x", encoding="utf-8") as stream:
        json.dump({**report, "phase": "operator_preparation_started"}, stream, indent=2, sort_keys=True)
    def save_phase(phase):
        report["phase"] = phase
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    eve = ssh_client(EVE_PINS)
    soc = ssh_client(GUEST_PINS)
    try:
        eve.connect("192.168.125.10", username="root", password=eve_password, look_for_keys=False,
                    allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
        report["eve_ssh_public_fingerprint"] = fingerprint(eve)
        source_meta = execute(eve, ["/usr/bin/python3", "-"], source='import json,sys,os,importlib.metadata;from pathlib import Path;print(json.dumps({"euid":os.geteuid(),"python":sys.version.split()[0],"cryptography":importlib.metadata.version("cryptography"),"eve_marker":Path("/opt/unetlab").is_dir()}))')
        if source_meta["euid"] != 0 or not source_meta["eve_marker"]:
            raise ValueError("native signing source is not the EVE operator host")
        report["eve_signing_runtime"] = source_meta
        eve_sftp = eve.open_sftp()
        try:
            eve_sftp.mkdir(source_dir, mode=0o700)
            for name in SOURCES:
                with eve_sftp.open(source_dir + "/" + name, "wx") as target:
                    target.write((HERE / name).read_bytes())
                eve_sftp.chmod(source_dir + "/" + name, 0o600)
            prepared = execute(eve, ["/usr/bin/python3", source_dir + "/prepare_credentials.py", "--output", bundle,
                                     "--uid", "62020", "--python-executable", "/usr/bin/python3.12"], timeout=40)
            report["existing_public_ca_pem_sha256"] = prepared["existing_ca_pem_sha256"]
            report["new_client_certificate_sha256"] = prepared["distinct_client_certificate_sha256"]
            report["role_install_manifest_sha256"] = prepared["install_manifest_sha256"]
            report["operator_private_bundle"] = bundle
            save_phase("distinct_native_leaves_prepared_on_eve_only")
            key = paramiko.Ed25519Key.from_private_key_file(str(KEY))
            soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False, allow_agent=False,
                        timeout=10, auth_timeout=10, banner_timeout=10)
            report["soc_ssh_public_fingerprint"] = fingerprint(soc)
            for asset, ip in TARGETS.items():
                channel = soc.get_transport().open_channel("direct-tcpip", (ip, 22), ("192.168.125.1", 0), timeout=10)
                guest = ssh_client(GUEST_PINS)
                try:
                    guest.connect(ip, username="lab02", pkey=key, sock=channel, look_for_keys=False,
                                  allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
                    identity = execute(guest, ["sudo", "-n", "/usr/bin/python3", "-"],
                                       source='import json,hashlib;from pathlib import Path;print(json.dumps({"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"machine_id_sha256":hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest()}))')
                    role_root = bundle + "/" + asset.lower()
                    expected = set(specifications(asset)) | {"install-manifest.json"}
                    files = {}
                    for relative in sorted(expected):
                        # Exact role whitelist; never traverse operator-only,
                        # CA key, other roles or the root private bundle.
                        with eve_sftp.open(role_root + "/" + relative, "rb") as stream:
                            content = stream.read(131073)
                        if len(content) > 131072:
                            raise ValueError("native role file exceeds its fixed bound")
                        files[relative] = base64.b64encode(content).decode()
                    manifest_sha = hashlib.sha256(base64.b64decode(files["install-manifest.json"])).hexdigest()
                    if manifest_sha != prepared["install_manifest_sha256"][asset]:
                        raise ValueError("native role manifest differs from the signed preparation receipt")
                    manifest = json.loads(base64.b64decode(files["install-manifest.json"]))
                    for name in SOURCES[:4]:
                        if manifest["files"]["opt/lab02/native-state-sensor/" + name] != report["source_sha256"][name]:
                            raise ValueError("native runtime source differs from approved operator source")
                    if manifest["files"]["etc/systemd/system/lab02-data-agent.service"] != report["source_sha256"]["lab02-data-agent.service"]:
                        raise ValueError("native unit differs from approved operator source")
                    stage = "/root/lab02-native-stage-" + timestamp + "-" + asset.lower()
                    payload = {"asset": asset, "stage": stage, "files": files, "manifest_sha256": manifest_sha,
                               "installer": base64.b64encode((HERE / "install_guest.py").read_bytes()).decode()}
                    staged = execute(guest, ["sudo", "-n", "/usr/bin/python3", "-c", STAGE], source=json.dumps(payload), timeout=30)
                    report["targets"][asset] = {"stage": stage, "manifest_sha256": manifest_sha,
                                                 "status": "role_staged_no_installer_apply"}
                    save_phase(asset.lower() + "_private_stage_ready")
                    argv = ["sudo", "-n", "/usr/bin/python3", "-B", staged["installer"], "--asset", asset, "--stage", stage,
                            "--manifest-sha256", manifest_sha, "--expected-boot-id", identity["boot_id"],
                            "--expected-machine-id-sha256", identity["machine_id_sha256"]]
                    planned = execute(guest, argv, timeout=30)
                    if planned["status"] != "reviewed_plan_only":
                        raise ValueError("native installer did not produce the explicit no-apply plan")
                    applied = execute(guest, [*argv, "--apply"], timeout=40)
                    if applied["status"] != "source_account_credentials_installed_no_listener_no_audit":
                        raise ValueError("native source installation did not finish its bounded stage")
                    # Installer's detailed per-file key hashes stay in private
                    # role manifests/memory; public receipt has opaque manifest
                    # digest, source hashes and public certificate fingerprints.
                    report["targets"][asset] = {name: applied[name] for name in
                        ("status", "asset_id", "uid", "gid", "reviewed_manifest_sha256", "preflight",
                         "listener_started", "service_enabled", "audit_changed")}
                    report["targets"][asset].update({"ssh_public_fingerprint": fingerprint(guest),
                                                      "stage": stage, "installer_plan_status": planned["status"]})
                    save_phase(asset.lower() + "_source_installed_no_audit_no_listener")
                finally:
                    guest.close(); channel.close()
        finally:
            eve_sftp.close()
    finally:
        soc.close(); eve.close()
    save_phase("both_roles_source_installed_no_audit_no_listener")
    return output
