"""Small, fixed data-plane contract. Importing this module has no side effects."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat

UNIT = "lab02-data-agent.service"
PRODUCER = "lab02-native-state-sensor-v1"
CODE = PurePosixPath("/opt/lab02/native-state-sensor")
CONFIG = PurePosixPath("/etc/lab02-native/config.json")
FIXTURE = PurePosixPath("/srv/lab02-native/fixture.bin")
PORT = 9443
MAX_FIXTURE = 4096
MAX_REQUEST = 256
MAX_RESPONSE = 8192
MAX_ACTIONS = 8
SESSION_SECONDS = 20.0
IO_SECONDS = 3.0
ASSETS = {"DMZ": "10.10.10.10", "INTERNAL": "10.10.30.10"}
INITIAL_PEERS = {"198.18.0.10", "10.10.20.10"}
OPERATIONS = {"open_session", "inventory", "remote_inventory", "read_fixture"}
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode("utf-8")).hexdigest()


def finite_epoch(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("epoch must be a finite nonnegative number")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError("epoch must be a finite nonnegative number")
    return result


def request_operation(value: object, *, asset: str, opened: bool) -> str:
    if not isinstance(value, dict) or set(value) != {"operation"}:
        raise ValueError("only the operation field is accepted")
    operation = value["operation"]
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise ValueError("operation is not allowed")
    if (operation == "open_session") == opened:
        raise ValueError("open_session must occur exactly once before actions")
    if operation == "remote_inventory" and asset != "DMZ":
        raise ValueError("only DMZ may initiate the fixed remote inventory")
    return operation


def connection_id(client: tuple[str, int], server: tuple[str, int]) -> str:
    """Both endpoints derive this from their kernel socket tuple, never a body ID."""
    if (len(client) != 2 or len(server) != 2 or server[1] != PORT
            or not 0 < client[1] < 65536 or not isinstance(client[0], str)
            or not isinstance(server[0], str)):
        raise ValueError("invalid native IPv4 connection tuple")
    return "tcp-" + digest({"client": list(client), "server": list(server)})


def process_identity(proc: Path = Path("/proc"), pid: int | None = None) -> dict:
    pid = os.getpid() if pid is None else pid
    # comm can contain spaces/parentheses; field 22 starts after the last ')'.
    fields = (proc / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    ticks = int(fields[19])
    boot = (proc / "sys/kernel/random/boot_id").read_text().strip()
    return {"boot_id": boot, "pid": pid, "start_ticks": ticks,
            "process_ref": f"{pid}:{ticks}"}


def validate_config(config: object) -> dict:
    expected = {"schema_version", "asset_id", "uid", "python_executable",
                "fixture_sha256", "allowed_peers", "server_cert", "server_key",
                "ca_cert", "remote_client_cert", "remote_client_key"}
    if not isinstance(config, dict) or set(config) != expected or config["schema_version"] != 1:
        raise ValueError("unexpected native sensor configuration")
    asset = config["asset_id"]
    if asset not in ASSETS or isinstance(config["uid"], bool) or not isinstance(config["uid"], int) or not 100 <= config["uid"] <= 65533:
        raise ValueError("dedicated nonroot UID and known asset required")
    if not HEX64.fullmatch(str(config["fixture_sha256"])):
        raise ValueError("fixture SHA256 required")
    python = config["python_executable"]
    if not isinstance(python, str) or not re.fullmatch(r"/usr/bin/python3(?:\.\d+)?", python):
        raise ValueError("only the reviewed system Python interpreter is allowed")
    allowed_ips = INITIAL_PEERS if asset == "DMZ" else {ASSETS["DMZ"]}
    peers = config["allowed_peers"]
    if not isinstance(peers, list) or not peers or len(peers) > 3:
        raise ValueError("one to three pinned peer credentials required")
    fingerprints = set()
    for peer in peers:
        if (not isinstance(peer, dict) or set(peer) != {"ip", "certificate_sha256"}
                or peer["ip"] not in allowed_ips
                or not HEX64.fullmatch(str(peer["certificate_sha256"]))
                or peer["certificate_sha256"] in fingerprints):
            raise ValueError("peer must be an exact data-plane IP/certificate pin")
        fingerprints.add(peer["certificate_sha256"])
    paths = {"server_cert": "/etc/lab02-native/server.crt",
             "server_key": "/etc/lab02-native/server.key",
             "ca_cert": "/etc/lab02-native/ca.crt"}
    paths.update({"remote_client_cert": "/etc/lab02-native/remote-client.crt" if asset == "DMZ" else None,
                  "remote_client_key": "/etc/lab02-native/remote-client.key" if asset == "DMZ" else None})
    if any(config[key] != value for key, value in paths.items()):
        raise ValueError("credential paths must match the fixed role-specific layout")
    return config


def trusted_file(path: Path, *, secret: bool = False) -> None:
    path = Path(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o022 or (secret and info.st_mode & 0o007)):
        raise ValueError(f"root-owned regular file with reviewed permissions required: {path.name}")


def read_fixture(expected_sha256: str) -> tuple[bytes, dict]:
    """No caller path, symlink following, mutable fixture, or oversized read."""
    fd = os.open(FIXTURE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o222 or not 0 < info.st_size <= MAX_FIXTURE):
            raise ValueError("fixture ownership/mode/size is outside the fixed contract")
        data = os.read(fd, info.st_size)
        checksum = hashlib.sha256(data).hexdigest()
        if len(data) != info.st_size or len(data) > MAX_FIXTURE or checksum != expected_sha256:
            raise ValueError("fixture length or SHA256 differs from the reviewed artifact")
        return data, {"path": str(FIXTURE), "device": info.st_dev, "inode": info.st_ino,
                      "fd": fd, "bytes_read": len(data), "sha256": checksum}
    finally:
        os.close(fd)
