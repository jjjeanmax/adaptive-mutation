#!/usr/bin/python3
"""Fixed-role installer, PLAN by default. Never starts/enables a listener.

Only root may explicitly --apply a source/certificate manifest whose SHA was
reviewed on the operator host. --apply-audit is a separate additive stage.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys

UID = 62020
NAME = "lab02data"
UNIT = "lab02-data-agent.service"
CA_SHA = "290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca"
ADD_RULE = ["-a", "always,exit", "-F", "arch=b64", "-S",
            "execve,execveat,uname,openat,read,connect,bind,accept,accept4",
            "-F", "uid=62020", "-k", "lab02_native_uid"]
RULE_FILE = Path("/etc/audit/rules.d/73-lab02-native.rules")


def specifications(asset: str) -> dict:
    if asset not in {"DMZ", "INTERNAL"}:
        raise ValueError("only the two fixed native producer roles are installable")
    files = {f"opt/lab02/native-state-sensor/{name}": (0, 0o644) for name in
             ("contract.py", "service.py", "evidence.py", "collector.py")}
    files.update({"etc/systemd/system/" + UNIT: (0, 0o644),
                  "etc/lab02-native/config.json": (UID, 0o640),
                  "etc/lab02-native/server.key": (UID, 0o640),
                  "etc/lab02-native/server.crt": (0, 0o644),
                  "etc/lab02-native/ca.crt": (0, 0o644),
                  "srv/lab02-native/fixture.bin": (0, 0o444)})
    if asset == "DMZ":
        files.update({"etc/lab02-native/remote-client.key": (UID, 0o640),
                      "etc/lab02-native/remote-client.crt": (0, 0o644)})
    return files


def checked(argv: list[str]) -> bytes:
    result = subprocess.run(argv, check=False, capture_output=True, timeout=10,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
    if result.returncode:
        raise ValueError("fixed native validation command failed: " + Path(argv[0]).name)
    return result.stdout


def review_manifest(manifest: dict, asset: str) -> dict:
    expected = specifications(asset)
    if (set(manifest) != {"schema_version", "asset_id", "uid", "gid", "files"}
            or manifest["schema_version"] != 1 or manifest["asset_id"] != asset
            or manifest["uid"] != UID or manifest["gid"] != UID
            or not isinstance(manifest["files"], dict) or set(manifest["files"]) != set(expected)):
        raise ValueError("unexpected role/UID/source paths in the reviewed native manifest")
    return manifest


def stage_payload(stage: Path, asset: str, manifest_sha256: str) -> tuple[dict, dict]:
    expected = specifications(asset)
    if os.name != "posix" or os.geteuid() != 0:
        raise ValueError("native install planning/application requires the root Linux guest")
    if not stage.is_absolute() or stage.is_symlink() or stage.resolve(strict=True) != stage:
        raise ValueError("staging path must already be absolute, canonical and not a symlink")
    for parent in (stage, *stage.parents):
        info = parent.lstat()
        if parent.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("canonical root-owned non-writable staging ancestors required")
    if stage.stat().st_mode & 0o077:
        raise ValueError("private staging directory must be root-only")
    manifest_path = stage / "install-manifest.json"
    info = manifest_path.lstat()
    if manifest_path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("root-owned regular install manifest required")
    raw = manifest_path.read_bytes()
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise ValueError("operator-reviewed install manifest digest mismatch")
    manifest = review_manifest(json.loads(raw), asset)
    actual = set()
    for path in stage.rglob("*"):
        if path.is_symlink():
            raise ValueError("staging must not contain symlinks")
        if path.is_file():
            actual.add(path.relative_to(stage).as_posix())
    if actual != set(expected) | {"install-manifest.json"}:
        raise ValueError("staging contains missing/extra files, other-role or operator credentials")
    payload = {}
    for relative in expected:
        path = stage / relative
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 131072:
            raise ValueError("untrusted/oversized staged native file")
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != manifest["files"][relative]:
            raise ValueError("reviewed native source/certificate file digest mismatch")
        payload[relative] = content
    return manifest, payload


def validate_certificates(stage: Path, payload: dict, asset: str) -> None:
    ca = stage / "etc/lab02-native/ca.crt"
    if hashlib.sha256(payload["etc/lab02-native/ca.crt"]).hexdigest() != CA_SHA:
        raise ValueError("native stage does not contain the existing enrolled public CA")
    prefix = stage / "etc/lab02-native"
    hostname = asset.lower() + "-native.lab02"
    address = "10.10.10.10" if asset == "DMZ" else "10.10.30.10"
    for option, value in (("-verify_hostname", hostname), ("-verify_ip", address)):
        checked(["/usr/bin/openssl", "verify", "-CAfile", str(ca), "-purpose", "sslserver",
                 option, value, str(prefix / "server.crt")])
    names = ["server"] + (["remote-client"] if asset == "DMZ" else [])
    for name in names:
        cert = prefix / (name + ".crt"); key = prefix / (name + ".key")
        public_cert = checked(["/usr/bin/openssl", "x509", "-in", str(cert), "-pubkey", "-noout"])
        public_key = checked(["/usr/bin/openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout"])
        if public_cert != public_key:
            raise ValueError("native role certificate and private key disagree")
        if name == "remote-client":
            checked(["/usr/bin/openssl", "verify", "-CAfile", str(ca), "-purpose", "sslclient", str(cert)])
    spec = importlib.util.spec_from_file_location("reviewed_native_contract", stage / "opt/lab02/native-state-sensor/contract.py")
    module = importlib.util.module_from_spec(spec)
    previous_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous_bytecode
    config = module.validate_config(json.loads(payload["etc/lab02-native/config.json"]))
    if config["asset_id"] != asset or config["uid"] != UID or config["python_executable"] != os.path.realpath("/usr/bin/python3"):
        raise ValueError("native config differs from the current fixed role/UID/interpreter")
    fixture = payload["srv/lab02-native/fixture.bin"]
    if not 0 < len(fixture) <= 4096 or hashlib.sha256(fixture).hexdigest() != config["fixture_sha256"]:
        raise ValueError("native fixture differs from its reviewed bound/digest")


def audit_state() -> tuple[dict, list[str]]:
    text = checked(["/usr/sbin/auditctl", "-s"]).decode()
    fields = dict(line.split(None, 1) for line in text.splitlines() if len(line.split(None, 1)) == 2)
    if fields.get("enabled") != "1" or fields.get("lost") != "0" or fields.get("backlog") != "0" or int(fields.get("pid", "0")) <= 0:
        raise ValueError("audit must already be active/unlocked with zero loss/backlog; no modes/counters are changed")
    rules = [line for line in checked(["/usr/sbin/auditctl", "-l"]).decode().splitlines() if line.strip() and line != "No rules"]
    return fields, rules


def fresh_preflight(asset: str, boot: str, machine_sha: str, *, existing_account: bool = False) -> dict:
    import pwd
    import grp
    if os.geteuid() != 0 or os.uname().machine != "x86_64" or socket.gethostname() != asset:
        raise ValueError("installer is not running on the exact root x86_64 target asset")
    if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != boot or hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest() != machine_sha:
        raise ValueError("target boot/machine identity differs from the reviewed native preflight")
    users = [entry for entry in pwd.getpwall() if entry.pw_name == NAME or entry.pw_uid == UID]
    groups = [entry for entry in grp.getgrall() if entry.gr_name == NAME or entry.gr_gid == UID]
    if existing_account:
        if (len(users) != 1 or len(groups) != 1 or users[0].pw_name != NAME or users[0].pw_uid != UID
                or users[0].pw_gid != UID or users[0].pw_shell != "/usr/sbin/nologin" or users[0].pw_dir != "/nonexistent"
                or groups[0].gr_name != NAME or groups[0].gr_gid != UID or groups[0].gr_mem):
            raise ValueError("dedicated native account/group has an unexpected alias or membership")
    elif users or groups:
        raise ValueError("dedicated native UID/name/group is no longer free; no account is modified")
    if checked(["/usr/bin/ss", "-H", "-ltn", "( sport = :9443 )"]).strip():
        raise ValueError("native9443 already has a listener; installation must not run a service")
    audit, rules = audit_state()
    return {"boot_id": boot, "machine_id_sha256": machine_sha, "audit_mode": audit["enabled"],
            "audit_lost": audit["lost"], "audit_backlog": audit["backlog"],
            "audit_rules_sha256": hashlib.sha256("\n".join(rules).encode()).hexdigest()}


def write_new(path: Path, content: bytes, gid: int, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchown(stream.fileno(), 0, gid)
        stream.write(content); stream.flush(); os.fsync(stream.fileno())
        os.fchmod(stream.fileno(), mode)


def install(stage: Path, asset: str, reviewed_sha: str, boot: str, machine_sha: str,
            *, apply: bool = False, apply_audit: bool = False) -> dict:
    if apply and apply_audit:
        raise ValueError("source/account installation and additive audit enrollment are separate reviewed stages")
    manifest, payload = stage_payload(stage, asset, reviewed_sha)
    validate_certificates(stage, payload, asset)
    preflight = fresh_preflight(asset, boot, machine_sha, existing_account=apply_audit)
    receipt = {"schema_version": 1, "asset_id": asset, "uid": UID, "gid": UID,
               "reviewed_manifest_sha256": reviewed_sha, "preflight": preflight,
               "listener_started": False, "service_enabled": False, "audit_changed": False,
               "status": "reviewed_plan_only", "files": manifest["files"]}
    if apply_audit:
        _, before = audit_state()
        if RULE_FILE.exists() or RULE_FILE.is_symlink() or any("lab02_native_uid" in line or "uid=62020" in line for line in before):
            raise ValueError("owned native audit rule/path already exists; no rules removed or duplicated")
        for relative, content in payload.items():
            if Path("/" + relative).read_bytes() != content:
                raise ValueError("installed native files differ before additive audit enrollment")
        write_new(RULE_FILE, (" ".join(ADD_RULE) + "\n").encode(), 0, 0o600)
        checked(["/usr/sbin/auditctl", *ADD_RULE])
        _, after = audit_state()
        added = [line for line in after if line not in before]
        if (any(line not in after for line in before) or len(added) != 1
                or "lab02_native_uid" not in added[0] or "uid=62020" not in added[0]):
            raise ValueError("audit enrollment did not add exactly the owned UID rule; inspect without flushing")
        receipt.update({"status": "owned_audit_rule_added_no_listener", "audit_changed": True})
        return receipt
    if not apply:
        return receipt
    specs = specifications(asset)
    for relative in specs:
        if Path("/" + relative).exists() or Path("/" + relative).is_symlink():
            raise ValueError("native destination already exists; installer never overwrites a target")
    directories = (("/opt/lab02", 0, 0o755), ("/opt/lab02/native-state-sensor", 0, 0o755),
                   ("/etc/lab02-native", UID, 0o750), ("/srv/lab02-native", 0, 0o755))
    for parent in ("/opt", "/etc", "/srv", "/etc/systemd/system"):
        path = Path(parent); info = path.lstat()
        if path.is_symlink() or not path.is_dir() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("native destination ancestor is not a protected root-owned directory")
    for path, gid, mode in directories:
        directory = Path(path)
        if directory.exists() or directory.is_symlink():
            info = directory.lstat()
            if directory.is_symlink() or not directory.is_dir() or info.st_uid != 0 or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode:
                raise ValueError("native installation directory has unexpected ownership/mode")
    checked(["/usr/sbin/groupadd", "--gid", str(UID), NAME])
    checked(["/usr/sbin/useradd", "--system", "--uid", str(UID), "--gid", str(UID), "--no-create-home",
             "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", NAME])
    for path, gid, mode in directories:
        directory = Path(path)
        if directory.exists():
            info = directory.lstat()
            if directory.is_symlink() or not directory.is_dir() or info.st_uid != 0 or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode:
                raise ValueError("native installation directory has unexpected ownership/mode")
        else:
            directory.mkdir(mode=mode); os.chown(directory, 0, gid); os.chmod(directory, mode)
    for relative, (gid, mode) in specs.items():
        write_new(Path("/" + relative), payload[relative], gid, mode)
    checked(["/usr/bin/systemd-analyze", "verify", "/etc/systemd/system/" + UNIT])
    checked(["/usr/bin/systemctl", "daemon-reload"])
    receipt["status"] = "source_account_credentials_installed_no_listener_no_audit"
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asset", choices=("DMZ", "INTERNAL"), required=True)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--expected-boot-id", required=True)
    parser.add_argument("--expected-machine-id-sha256", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--apply-audit", action="store_true")
    args = parser.parse_args()
    print(json.dumps(install(args.stage, args.asset, args.manifest_sha256, args.expected_boot_id,
                             args.expected_machine_id_sha256, apply=args.apply, apply_audit=args.apply_audit),
                     sort_keys=True))


if __name__ == "__main__":
    main()
