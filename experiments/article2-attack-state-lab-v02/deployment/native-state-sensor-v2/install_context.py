#!/usr/bin/python3
"""Closed native-v2 config/unit installer: PLAN unless explicit --apply.

Root receives only selected-role bytes on stdin. No CA/issuer private key,
old-config overwrite, service start/stop/enable, audit or network mutation.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile

RUNTIME = Path("/opt/lab02/native-state-sensor-v2")
if RUNTIME.is_dir() and str(RUNTIME) not in sys.path:sys.path.insert(0, str(RUNTIME))
from native_v2_contract import CONFIG, CONTEXT_ROOT, PUBLIC_KEY, REGISTRY, TRANSPORT, UNIT, canonical, load_base, secure_file, sha, strict_json, validate_enrollment
import authz_context

UID = 62020
CA_SHA = "290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca"
HELPER_SHA = "78ac88768df37d6ab2aed7bd4bb1de69f0f88b86cb2e53b33dd2143bf7b3bee0"
MODULES = {"native_v2_contract.py", "native_v2_producer.py", "native_v2_context.py", "prepare_windows.py", "service.py", "collector.py", "authz_context.py"}
PAYLOAD_FIELDS = {"schema_version", "asset_id", "source_stage", "source_manifest_sha256", "issuer_id", "public_key_sha256",
    "registry_file_sha256", "qa_certificate_sha256", "service_certificate_sha256", "qa_certificate_base64", "service_certificate_base64",
    "service_private_key_base64", "signed_registry_base64", "issuer_public_key_base64"}


def command(argv):
    result = subprocess.run(argv, check=False, capture_output=True, timeout=10,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
    if result.returncode:raise ValueError("fixed native-v2 installation validation command failed")
    return result.stdout


def protected_directory(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:raise ValueError("canonical native-v2 destination parent required")
    for item in (path, *path.parents):
        info = item.lstat()
        if item.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("native-v2 destination parent not protected root directory")


def decode_payload(payload):
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_FIELDS or type(payload["schema_version"]) is not int or payload["schema_version"] != 2 or payload["asset_id"] not in {"DMZ", "INTERNAL"}:
        raise ValueError("closed native-v2 role payload required")
    if not isinstance(payload["source_stage"], str) or not re.fullmatch(r"/root/native-v2-source-stage-\d{8}T\d{6}Z", payload["source_stage"]):raise ValueError("native-v2 source review directory outside fixed scope")
    if not isinstance(payload["issuer_id"], str) or not 1 <= len(payload["issuer_id"]) <= 128:raise ValueError("native-v2 issuer identifier required")
    for field in ("source_manifest_sha256", "public_key_sha256", "registry_file_sha256", "qa_certificate_sha256", "service_certificate_sha256"):
        if not isinstance(payload[field], str) or not re.fullmatch(r"[0-9a-f]{64}", payload[field]):raise ValueError("native-v2 independent public pin required")
    decoded = {}
    for field, limit in (("qa_certificate_base64", 16384), ("service_certificate_base64", 16384),
                         ("signed_registry_base64", 65536), ("issuer_public_key_base64", 4096)):
        value = payload[field]
        if not isinstance(value, str) or len(value) > (limit+2)//3*4:raise ValueError("native-v2 role material exceeds bound")
        try:raw = base64.b64decode(value, validate=True)
        except ValueError:raise ValueError("native-v2 role material encoding invalid") from None
        if not 0 < len(raw) <= limit:raise ValueError("native-v2 role material size invalid")
        decoded[field] = raw
    key = payload["service_private_key_base64"]
    if payload["asset_id"] == "INTERNAL":
        if key is not None:raise ValueError("INTERNAL must never receive another role's private client key")
    else:
        if not isinstance(key, str) or len(key) > 24000:raise ValueError("only the DMZ own service key is permitted")
        try:decoded["service_private_key_base64"] = base64.b64decode(key, validate=True)
        except ValueError:raise ValueError("own service key encoding invalid") from None
        if not 0 < len(decoded["service_private_key_base64"]) <= 16384:raise ValueError("own service key size invalid")
    if sha(decoded["signed_registry_base64"]) != payload["registry_file_sha256"]:raise ValueError("signed registry file pin mismatch")
    return decoded


def cert_pin(raw):
    if raw.count(b"-----BEGIN CERTIFICATE-----") != 1 or raw.count(b"-----END CERTIFICATE-----") != 1 or b"PRIVATE KEY" in raw:
        raise ValueError("one public TLS leaf certificate required")
    try:return sha(ssl.PEM_cert_to_DER_cert(raw.decode("ascii")))
    except (ValueError, UnicodeError):raise ValueError("public TLS certificate invalid") from None


def validate_source_manifest(value, asset):
    expected = {"schema_version", "asset_id", "kind", "runtime_source_directory", "module_sha256", "unit_sha256",
                "reviewed_v1_source_sha256", "etc_written", "unit_installed", "daemon_reloaded", "service_action", "credential_or_registry_staged"}
    if (not isinstance(value, dict) or set(value) != expected or value["schema_version"] != 2 or value["asset_id"] != asset
            or value["kind"] != "public_native_v2_source_stage_only" or value["runtime_source_directory"] != str(RUNTIME)
            or not isinstance(value["module_sha256"], dict) or set(value["module_sha256"]) != MODULES
            or any(not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) for digest in value["module_sha256"].values())
            or not isinstance(value["unit_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", value["unit_sha256"])
            or value["reviewed_v1_source_sha256"] != {"contract.py": "b6ffbc4cfd5e7ee4e0e2cbca599c8cc5fb39731f149d059413c0b7603b381653",
                "service.py": "d8c1b1377c9bf086ecafc51559cc48019599b8db721df4d7b152cd2e091c3cef"}
            or any(value[key] is not False for key in ("etc_written", "unit_installed", "daemon_reloaded", "service_action", "credential_or_registry_staged"))):
        raise ValueError("native-v2 source review manifest is not the exact closed staged release")
    return value


def snapshot(asset):
    tracked = ["ssh.service", "systemd-networkd.service", "auditd.service", "lab02-data-agent.service"]
    tracked += ["apache2.service"] if asset == "DMZ" else ["lab02-api.service", "lab02-ldap.service", "lab02-db.service", "lab02-dns.service"]
    services = {}
    for unit in tracked:
        row = dict(line.split("=", 1) for line in command(["/usr/bin/systemctl", "show", unit,
            "--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ExecMainStartTimestampMonotonic"]).decode().splitlines())
        if row.get("LoadState") != "loaded" or row.get("ActiveState") != "active":raise ValueError("existing protected service is not active")
        services[unit] = row
    helper = Path("/usr/local/libexec/lab02-guest-boundary-native-v1.py")
    if sha(secure_file(helper, 131072)[0]) != HELPER_SHA:raise ValueError("native boundary helper pin changed")
    spec = importlib.util.spec_from_file_location("native_v2_config_boundary_read", helper)
    module = importlib.util.module_from_spec(spec); sys.modules[spec.name] = module; spec.loader.exec_module(module)
    role = asset.lower()
    kernel = strict_json(command(["/usr/sbin/nft", "-j", "list", "table", "inet", "lab02_"+role+"_filter"]))
    verify = strict_json(command(["/usr/bin/python3", "-I", "-B", str(helper), "verify"]))
    audit = dict(line.split(None, 1) for line in command(["/usr/sbin/auditctl", "-s"]).decode().splitlines() if len(line.split(None, 1)) == 2)
    if audit.get("enabled") != "1" or audit.get("lost") != "0" or audit.get("backlog") != "0":raise ValueError("native-v2 preflight audit locked/lost/backlogged")
    rules = command(["/usr/sbin/auditctl", "-l"])
    if len([line for line in rules.decode().splitlines() if line.strip()]) != 1 or b"uid=62020" not in rules or b"lab02_native_uid" not in rules:
        raise ValueError("native-v2 preflight requires the unchanged one owned audit UID rule")
    return {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "machine_id_sha256": sha(Path("/etc/machine-id").read_bytes()), "services": services,
        "boundary_fingerprint": module.fingerprint(kernel, role), "boundary_verify": verify,
        "audit_mode": audit["enabled"], "audit_lost": audit["lost"], "audit_rules_sha256": sha(rules),
        "network_sha256": sha(command(["/usr/sbin/ip", "-j", "address", "show"])),
        "routes_sha256": sha(command(["/usr/sbin/ip", "-j", "route", "show", "table", "all"]))}


def install(payload, *, apply=False):
    if os.name != "posix" or os.geteuid() != 0:raise ValueError("native-v2 config install requires the exact root Linux guest")
    import pwd
    import grp
    decoded = decode_payload(payload); asset = payload["asset_id"]
    if os.uname().nodename != asset or os.uname().machine != "x86_64":raise ValueError("native-v2 role/architecture mismatch")
    for parent in ("/etc", "/etc/systemd/system", "/opt/lab02", RUNTIME):protected_directory(parent)
    user, group = pwd.getpwnam("lab02data"), grp.getgrnam("lab02data")
    if user.pw_uid != UID or user.pw_gid != UID or user.pw_shell != "/usr/sbin/nologin" or group.gr_gid != UID or group.gr_mem:
        raise ValueError("native-v2 dedicated account/group no longer exact")
    destination, unit_path = Path(CONTEXT_ROOT), Path("/etc/systemd/system")/UNIT
    if destination.exists() or destination.is_symlink() or unit_path.exists() or unit_path.is_symlink():
        raise ValueError("native-v2 new config/unit destinations must be absent")
    stage = Path(payload["source_stage"]);protected_directory(stage)
    manifest_raw, _ = secure_file(stage/"source-manifest.json", 65536)
    if sha(manifest_raw) != payload["source_manifest_sha256"]:raise ValueError("native-v2 source review manifest pin mismatch")
    source_manifest = validate_source_manifest(strict_json(manifest_raw), asset)
    for filename, digest in source_manifest["module_sha256"].items():
        source_raw, source_meta = secure_file(RUNTIME/filename, 131072)
        if sha(source_raw) != digest or source_meta["gid"] != 0 or source_meta["mode"] != 0o644:raise ValueError("staged native-v2 public source changed")
    if {path.name for path in RUNTIME.iterdir()} != set(source_manifest["module_sha256"]):raise ValueError("staged source has unreserved extras")
    unit_raw, _ = secure_file(stage/UNIT, 16384)
    if sha(unit_raw) != source_manifest["unit_sha256"]:raise ValueError("staged native-v2 unit pin changed")
    base = load_base("contract.py", runtime=True); load_base("service.py", runtime=True)
    old_raw, old_meta = secure_file(Path("/etc/lab02-native/config.json"))
    old = base.validate_config(strict_json(old_raw))
    if old["asset_id"] != asset or old["uid"] != UID or old["python_executable"] != os.path.realpath("/usr/bin/python3"):
        raise ValueError("native-v1 transport identity changed")
    ca_path = Path("/etc/lab02-native/ca.crt")
    if sha(secure_file(ca_path, 16384)[0]) != CA_SHA:raise ValueError("native-v2 existing public CA pin mismatch")
    qa_fp, svc_fp = cert_pin(decoded["qa_certificate_base64"]), cert_pin(decoded["service_certificate_base64"])
    if qa_fp != payload["qa_certificate_sha256"] or svc_fp != payload["service_certificate_sha256"] or qa_fp == svc_fp:
        raise ValueError("actual selected QA/service public fingerprints differ from independent pins")
    registry = authz_context.verify_registry(decoded["signed_registry_base64"], decoded["issuer_public_key_base64"],
        expected_issuer=payload["issuer_id"], expected_public_key_sha256=payload["public_key_sha256"])
    for fingerprint, principal, principal_type in ((qa_fp, "qa_tr", "tester"), (svc_fp, "dmz_svc_tr", "service")):
        subject = registry.subjects.get(("certificate_sha256", fingerprint))
        if subject is None or subject["principal_id"] != principal or subject["principal_type"] != principal_type:
            raise ValueError("initial native-v2 registry does not bind the actual selected cohort pair")
    # Only temporary private validation files, removed by TemporaryDirectory.
    # Never print key bytes/hashes or copy an issuer/CA private key.
    with tempfile.TemporaryDirectory(prefix="native-v2-context-review-") as directory:
        temporary = Path(directory)
        for label, field in (("qa", "qa_certificate_base64"), ("svc", "service_certificate_base64")):
            path = temporary/(label+".crt");path.write_bytes(decoded[field])
            command(["/usr/bin/openssl", "verify", "-CAfile", str(ca_path), "-purpose", "sslclient", str(path)])
        if asset == "DMZ":
            key_path=temporary/"svc.key";key_path.write_bytes(decoded["service_private_key_base64"]);key_path.chmod(0o600)
            public_cert=command(["/usr/bin/openssl","x509","-in",str(temporary/"svc.crt"),"-pubkey","-noout"])
            public_key=command(["/usr/bin/openssl","pkey","-in",str(key_path),"-passin","pass:","-pubout"])
            public_ca=command(["/usr/bin/openssl","x509","-in",str(ca_path),"-pubkey","-noout"])
            if public_key!=public_cert or public_key==public_ca:raise ValueError("own service key/certificate pair invalid or reuses CA identity")
    native_transport={**old,"allowed_peers":[{"ip":"10.10.20.10" if asset=="DMZ" else "10.10.10.10","certificate_sha256":qa_fp if asset=="DMZ" else svc_fp}]}
    if {key:value for key,value in native_transport.items() if key!="allowed_peers"}!={key:value for key,value in old.items() if key!="allowed_peers"}:
        raise ValueError("native-v1 transport fields besides actual peer would change")
    base.validate_config(native_transport)
    enrollment={"schema_version":2,"asset_id":asset,"issuer_id":registry.issuer_id,"public_key_sha256":registry.public_key_sha256,
        "registry_path":str(REGISTRY),"public_key_path":str(PUBLIC_KEY),"outgoing_credentials":[] if asset=="INTERNAL" else [{
            "peer_certificate_sha256":qa_fp,"certificate_sha256":svc_fp,"certificate_path":str(CONTEXT_ROOT/"tls/active.crt"),"private_key_path":str(CONTEXT_ROOT/"tls/active.key")}]}
    validate_enrollment(enrollment)
    before=snapshot(asset)
    receipt={"schema_version":2,"asset_id":asset,"status":"native_v2_config_unit_review_plan_only",
        "old_native_config_sha256":sha(old_raw),"source_manifest_sha256":payload["source_manifest_sha256"],
        "public_key_sha256":registry.public_key_sha256,"issuer_id":registry.issuer_id,"registry_id":registry.registry_id,
        "registry_file_sha256":payload["registry_file_sha256"],"qa_certificate_sha256":qa_fp,"own_service_certificate_sha256":svc_fp,
        "native_allowed_peer":native_transport["allowed_peers"],"before":before,"old_config_untouched":True,
        "planned_files":[str(CONFIG),str(TRANSPORT),str(REGISTRY),str(PUBLIC_KEY),str(unit_path)] +
            ([str(CONTEXT_ROOT/"tls/active.crt"),str(CONTEXT_ROOT/"tls/active.key")] if asset=="DMZ" else []),
        "services_started_stopped_enabled":False,"audit_changed":False,"network_changed":False,"daemon_reloaded":False}
    if not apply:return receipt
    destination.mkdir(mode=0o750);os.chown(destination,0,UID);os.chmod(destination,0o750)
    files={Path(CONFIG):canonical(enrollment)+b"\n",Path(TRANSPORT):canonical(native_transport)+b"\n",
           Path(REGISTRY):decoded["signed_registry_base64"],Path(PUBLIC_KEY):decoded["issuer_public_key_base64"]}
    if asset=="DMZ":
        (destination/"tls").mkdir(mode=0o750);os.chown(destination/"tls",0,UID);os.chmod(destination/"tls",0o750)
        files[destination/"tls/active.crt"]=decoded["service_certificate_base64"]
        files[destination/"tls/active.key"]=decoded["service_private_key_base64"]
    for path,raw in files.items():write_new(path,raw,UID,0o640)
    write_new(unit_path,unit_raw,0,0o644)
    for path,expected in {**files,unit_path:unit_raw}.items():
        actual,metadata=secure_file(path,131072)
        if actual!=expected or metadata["gid"]!=(0 if path==unit_path else UID) or metadata["mode"]!=(0o644 if path==unit_path else 0o640):
            raise ValueError("new native-v2 installed bytes/ownership/mode differ from the closed role plan")
    expected_paths={Path(CONFIG).name,Path(TRANSPORT).name,Path(REGISTRY).name,Path(PUBLIC_KEY).name}
    if asset=="DMZ":expected_paths.add("tls")
    if {path.name for path in destination.iterdir()}!=expected_paths or (asset=="DMZ" and {path.name for path in (destination/"tls").iterdir()}!={"active.crt","active.key"}):
        raise ValueError("new native-v2 context role directory has unreserved files")
    command(["/usr/bin/systemd-analyze","verify",str(unit_path)])
    command(["/usr/bin/systemctl","daemon-reload"])
    after=snapshot(asset)
    if before!=after or secure_file(Path("/etc/lab02-native/config.json"))[0]!=old_raw:
        raise ValueError("existing services/boundary/old transport changed during new native-v2 config staging")
    receipt.update(status="native_v2_config_and_unit_installed_not_started",daemon_reloaded=True,after=after)
    return receipt


def write_new(path, raw, gid, mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        os.fchown(stream.fileno(),0,gid);stream.write(raw);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),mode)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--apply",action="store_true");args=parser.parse_args()
    raw=sys.stdin.buffer.read(262145)
    if len(raw)>262144:raise ValueError("native-v2 role input exceeds bound")
    print(json.dumps(install(strict_json(raw),apply=args.apply),sort_keys=True))
