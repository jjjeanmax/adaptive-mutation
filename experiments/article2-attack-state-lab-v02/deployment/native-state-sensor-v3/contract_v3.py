"""New bounded delegated-session source contract; no activity on import.

V1/V2 bytes and semantics are not relabeled by this source. A new collector
must independently enroll its implementation, worker argv and Journal unit.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import ssl
import stat

UNIT = "lab02-data-agent-v3.service"
IDENTIFIER = "lab02-native-delegated-v3"
PRODUCER = "lab02-native-delegated-session-v3"
CODE = PurePosixPath("/opt/lab02/native-state-sensor-v3")
CONFIG = PurePosixPath("/etc/lab02-native-context-v3/native-transport.json")
CONTEXT_ROOT = PurePosixPath("/etc/lab02-native-context-v3")
FIXTURE = PurePosixPath("/srv/lab02-native/fixture.bin")
PORT = 9443
MAX_FIXTURE, MAX_REQUEST, MAX_RESPONSE = 4096, 256, 8192
MAX_ACTIONS, SESSION_SECONDS, IO_SECONDS = 8, 20.0, 3.0
ASSETS = {"DMZ": "10.10.10.10", "INTERNAL": "10.10.30.10"}
INITIAL_PEERS = {"198.18.0.10", "10.10.20.10"}
OPERATIONS = {"open_session", "inventory", "remote_inventory", "read_fixture", "remote_read_fixture"}
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def sha(raw):return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:raise ValueError("duplicate native-v3 JSON member")
            value[key] = item
        return value
    def invalid(_):raise ValueError("nonfinite native-v3 JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def request_operation(value, *, asset, opened):
    if not isinstance(value, dict) or set(value) != {"operation"}:
        raise ValueError("only the fixed operation field is accepted")
    operation = value["operation"]
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise ValueError("unenrolled native-v3 operation")
    if (operation == "open_session") == opened:
        raise ValueError("open_session must occur exactly once before actions")
    if operation in {"remote_inventory", "remote_read_fixture"} and asset != "DMZ":
        raise ValueError("only DMZ may own the fixed delegated connection")
    return operation


def connection_id(client, server):
    if (len(client) != 2 or len(server) != 2 or server[1] != PORT
            or type(client[1]) is not int or not 0 < client[1] < 65536
            or not isinstance(client[0], str) or not isinstance(server[0], str)):
        raise ValueError("actual fixed native TCP endpoint required")
    return "tcp-v3-" + sha(canonical({"client": list(client), "server": list(server)}))


def process_identity(proc=Path("/proc"), pid=None):
    pid = os.getpid() if pid is None else pid
    fields = (proc / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    ticks = int(fields[19])
    boot = (proc / "sys/kernel/random/boot_id").read_text().strip()
    return {"boot_id": boot, "pid": pid, "start_ticks": ticks,
            "process_ref": f"{pid}:{ticks}"}


def trusted_file(path, *, secret=False, maximum=131072):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical root-owned native-v3 source required")
    for ancestor in path.parents:
        info = ancestor.lstat()
        if (ancestor.is_symlink() or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o022):
            raise ValueError("native-v3 source ancestor is writable or unowned")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o022 or (secret and info.st_mode & 0o007)
            or not 0 < info.st_size <= maximum):
        raise ValueError("protected native-v3 regular file required")
    return path.read_bytes()


def validate_config(value):
    fields = {"schema_version", "asset_id", "uid", "python_executable", "fixture_sha256",
              "allowed_peers", "server_cert", "server_key", "ca_cert"}
    if (not isinstance(value, dict) or set(value) != fields
            or type(value["schema_version"]) is not int or value["schema_version"] != 3):
        raise ValueError("explicit new native-v3 transport configuration required")
    asset = value["asset_id"]
    if (asset not in ASSETS or type(value["uid"]) is not int or not 100 <= value["uid"] <= 65533
            or not isinstance(value["fixture_sha256"], str) or not HEX64.fullmatch(value["fixture_sha256"])
            or not isinstance(value["python_executable"], str)
            or not re.fullmatch(r"/usr/bin/python3(?:\.\d+)?", value["python_executable"])):
        raise ValueError("known native asset, nonroot UID and interpreter required")
    peers = value["allowed_peers"]
    ips = INITIAL_PEERS if asset == "DMZ" else {ASSETS["DMZ"]}
    if not isinstance(peers, list) or not 1 <= len(peers) <= 3:
        raise ValueError("bounded native-v3 peer pins required")
    seen = set()
    for peer in peers:
        if (not isinstance(peer, dict) or set(peer) != {"ip", "certificate_sha256"}
                or peer["ip"] not in ips or not isinstance(peer["certificate_sha256"], str)
                or not HEX64.fullmatch(peer["certificate_sha256"]) or peer["certificate_sha256"] in seen):
            raise ValueError("one actual data-plane peer/certificate mapping required")
        seen.add(peer["certificate_sha256"])
    for name, filename in (("server_cert", "server.crt"), ("server_key", "server.key"), ("ca_cert", "ca.crt")):
        if value[name] != "/etc/lab02-native/" + filename:
            raise ValueError("fixed native-v3 TLS role paths required")
    return value


def outgoing_public_pin(entry):
    fields = {"peer_certificate_sha256", "certificate_sha256", "certificate_path", "private_key_path"}
    if (not isinstance(entry, dict) or set(entry) != fields or any(
            not isinstance(entry[k], str) or not HEX64.fullmatch(entry[k])
            for k in ("peer_certificate_sha256", "certificate_sha256"))):
        raise ValueError("explicit own-role outgoing credential mapping required")
    for field, suffix in (("certificate_path", ".crt"), ("private_key_path", ".key")):
        path = PurePosixPath(entry[field])
        if (path.parent != CONTEXT_ROOT / "tls" or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}" + re.escape(suffix), path.name)):
            raise ValueError("own outgoing credential outside native-v3 root directory")
    raw = trusted_file(entry["certificate_path"], maximum=16384)
    fingerprint = sha(ssl.PEM_cert_to_DER_cert(raw.decode("ascii")))
    if fingerprint != entry["certificate_sha256"]:
        raise ValueError("own native-v3 outgoing certificate changed")
    trusted_file(entry["private_key_path"], secret=True, maximum=16384)
    return fingerprint


def read_fixture(expected_sha256):
    """One fixed immutable, bounded file; no caller-selected path or payload."""
    fd = os.open(FIXTURE, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o222 or not 0 < info.st_size <= MAX_FIXTURE):
            raise ValueError("native-v3 fixture custody or size differs")
        data = os.read(fd, info.st_size)
        checksum = sha(data)
        if len(data) != info.st_size or checksum != expected_sha256:
            raise ValueError("native-v3 fixture byte count or digest differs")
        return data, {"path": str(FIXTURE), "device": info.st_dev, "inode": info.st_ino,
                      "fd": fd, "bytes_read": len(data), "sha256": checksum}
    finally:os.close(fd)
