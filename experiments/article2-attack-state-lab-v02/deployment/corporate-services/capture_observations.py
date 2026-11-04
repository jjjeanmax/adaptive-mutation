"""Explicit, read-only INTERNAL journal snapshots; no estimator or GT generation.

Run the client on the Windows operator host only after a real run. The same
stdlib source runs through sudo/stdin on INTERNAL, without creating a script
there. Paramiko is imported only by the Windows client. No first-use key trust.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid


SOC = "192.168.125.20"
TARGET = "10.10.40.5"
MAC = "52:54:20:02:05:00"
UNIT = "lab02-api.service"
API = "/opt/lab02-services/corporate_api.py"
API_SHA256 = "f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca"
LOG_DIRECTORY = "/var/log/lab02-api"
FILES = {
    "api-access.jsonl": "observations",
    "iam-observations.jsonl": "observations",
    "api-bindings.jsonl": "enrichment",
}
MAX_BYTES = 4 * 1024 * 1024
MAX_REPLY = 3 * ((MAX_BYTES + 2) // 3 * 4) + 256 * 1024
MAX_LINE = 16384
USERNAME = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
ROUTE = re.compile(r"/(?:healthz|api/(?:session|login|items(?:/[1-9][0-9]{0,8})?|unmatched/[0-9a-f]{24})|unmatched/[0-9a-f]{24})\Z")


def operator_wall_ns():
    """Actual UTC clock; Python 3.12's Windows default may be coarse.

    https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemtimepreciseasfiletime
    Precision is not absolute UTC accuracy. Step checks remain in force.
    """
    if sys.platform != "win32":
        return time.time_ns()
    import ctypes
    value = ctypes.c_uint64()
    function = ctypes.windll.kernel32.GetSystemTimePreciseAsFileTime
    function.argtypes = [ctypes.POINTER(ctypes.c_uint64)]
    function.restype = None
    function(ctypes.byref(value))
    return value.value * 100 - 11644473600000000000


def fail(message):
    # Never include a raw row, command stderr or any credential-bearing value.
    raise ValueError(message)


def strict_json(raw):
    def pairs(values):
        out = {}
        for name, value in values:
            if name in out:
                fail("Duplicate JSON field")
            out[name] = value
        return out
    def invalid_constant(_):
        fail("Non-finite JSON number")
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
    except (json.JSONDecodeError, UnicodeDecodeError):
        fail("Invalid complete JSON record")


def fields(row, required, optional=()):
    if not isinstance(row, dict) or not set(required) <= set(row) <= set(required) | set(optional):
        fail("Unexpected observation fields")


def number(value, minimum=0):
    if type(value) not in (int, float) or not math.isfinite(value) or value < minimum:
        fail("Invalid observation number")


def identifier(value):
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            fail("Invalid server-issued identifier")
    except (ValueError, AttributeError):
        fail("Invalid server-issued identifier")


def validate_row(name, row):
    """Exact deployed schema, including nested allowlists; no silent stripping."""
    if name == "api-access.jsonl":
        fields(row, {"time", "remote_addr", "sensor_id", "host", "request_id", "uri",
                     "request_method", "status", "body_bytes_sent", "request_time"},
               {"http_x_forwarded_for"})
        if (row["sensor_id"] != "internal-api"
                or row["host"] != "api-backend.lab.test" or not isinstance(row["uri"], str)
                or not ROUTE.fullmatch(row["uri"])):
            fail("Unexpected API source or route")
        if row["request_method"] not in {"GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}:
            fail("Unexpected method")
        identifier(row["request_id"])
        for key in ("time", "request_time", "body_bytes_sent"):
            number(row[key])
        if type(row["body_bytes_sent"]) is not int or type(row["status"]) is not int or not 100 <= row["status"] <= 599:
            fail("Invalid API integer")
        if "http_x_forwarded_for" in row:
            if row["remote_addr"] != "10.10.10.10":
                fail("Unapproved proxy assertion source")
            try:
                ipaddress.IPv4Address(row["http_x_forwarded_for"])
            except (ValueError, TypeError):
                fail("Invalid proxy address assertion")
        try:
            ipaddress.IPv4Address(row["remote_addr"])
        except (ValueError, TypeError):
            fail("Invalid API peer address")
    elif name == "iam-observations.jsonl":
        fields(row, {"timestamp", "sensor_id", "request_id", "session_id", "principal_id", "operation", "result"})
        if row["sensor_id"] != "internal-api" or row["operation"] != "auth_attempt" or row["result"] not in {"success", "failure"}:
            fail("Unexpected IAM event")
        if not isinstance(row["principal_id"], str) or not USERNAME.fullmatch(row["principal_id"]):
            fail("Invalid IAM object identifier")
        number(row["timestamp"])
        identifier(row["request_id"])
        identifier(row["session_id"])
    elif name == "api-bindings.jsonl":
        common = {"verified", "authority", "namespace", "valid_from_epoch", "valid_until_epoch", "selector"}
        anonymous = {"entity_kind", "issuer_sensor_id", "server_session_id"}
        authenticated = {"principal_id", "source_context"}
        if not isinstance(row, dict):
            fail("Expected binding object")
        fields(row, common | (authenticated if "principal_id" in row else anonymous))
        if row["verified"] is not True or row["authority"] != "application" or row["namespace"] != "lab.test":
            fail("Unexpected binding authority")
        fields(row["selector"], {"sensor_id", "request_id"})
        if row["selector"]["sensor_id"] != "internal-api":
            fail("Unexpected binding selector")
        identifier(row["selector"]["request_id"])
        number(row["valid_from_epoch"])
        number(row["valid_until_epoch"])
        if row["valid_until_epoch"] <= row["valid_from_epoch"]:
            fail("Invalid binding validity")
        if "principal_id" in row:
            if not isinstance(row["principal_id"], str) or not USERNAME.fullmatch(row["principal_id"]):
                fail("Invalid authenticated principal")
            fields(row["source_context"], {"identity_verified"})
            if row["source_context"]["identity_verified"] is not True:
                fail("Unexpected identity assertion")
        else:
            if row["entity_kind"] != "server_session" or row["issuer_sensor_id"] != "internal-api":
                fail("Unexpected anonymous binding")
            identifier(row["server_session_id"])
    else:
        fail("Unapproved journal")


def complete_prefix(name, raw):
    """Keep original complete bytes; one trailing fragment is counted, not shown."""
    if name not in FILES or len(raw) > MAX_BYTES:
        fail("Unapproved or oversized journal")
    end = raw.rfind(b"\n") + 1
    prefix = raw[:end]
    timestamps = []
    count = 0
    for line in prefix.splitlines():
        if not line or len(line) > MAX_LINE:
            fail("Empty or oversized complete record")
        row = strict_json(line)
        validate_row(name, row)
        count += 1
        key = "time" if name == "api-access.jsonl" else "timestamp" if name == "iam-observations.jsonl" else None
        if key:
            timestamps.append(row[key])
    return prefix, {
        "records": count, "bytes": len(prefix), "sha256": hashlib.sha256(prefix).hexdigest(),
        "dropped_incomplete_tail_bytes": len(raw) - end,
        "first_event_epoch": min(timestamps) if timestamps else None,
        "last_event_epoch": max(timestamps) if timestamps else None,
    }


def command(args):
    result = subprocess.run(args, capture_output=True, timeout=8, check=False)
    if result.returncode or len(result.stdout) > 65536:
        fail("Native producer inspection failed")
    return result.stdout.decode("utf-8").strip()


def producer():
    import pwd
    account = pwd.getpwnam("lab02api")
    properties = dict(line.split("=", 1) for line in command([
        "systemctl", "show", UNIT, "--property=ActiveState,SubState,ExecMainPID,MainPID,User,Group"
    ]).splitlines())
    if any(properties.get(key) != value for key, value in {
        "ActiveState": "active", "SubState": "running", "User": "lab02api", "Group": "lab02api"
    }.items()):
        fail("Producer unit is not the enrolled active service")
    pid = int(properties.get("ExecMainPID", "0"))
    if pid <= 1 or str(pid) != properties.get("MainPID"):
        fail("Producer PID mismatch")
    proc = Path("/proc") / str(pid)
    if proc.stat().st_uid != account.pw_uid or (proc / "cmdline").read_bytes().split(b"\0") != [b"/usr/bin/python3", API.encode(), b""]:
        fail("Producer process identity mismatch")
    # Start ticks disambiguate PID reuse. Do not export process environment.
    start_ticks = int((proc / "stat").read_text().rpartition(") ")[2].split()[19])
    if hashlib.sha256(Path(API).read_bytes()).hexdigest() != API_SHA256:
        fail("Producer source digest differs from enrolled deployment")
    links = json.loads(command(["ip", "-j", "address", "show"]))
    match = [link for link in links if link.get("address", "").lower() == MAC and
             any(a.get("local") == TARGET and a.get("prefixlen") == 24 for a in link.get("addr_info", []))]
    if len(match) != 1 or command(["hostname"]) != "INTERNAL":
        fail("Target hostname or management NIC mismatch")
    return {"unit": UNIT, "pid": pid, "process_start_ticks": start_ticks,
            "uid": account.pw_uid, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "hostname": "INTERNAL", "management_ip": TARGET, "management_mac": MAC,
            "management_interface": match[0]["ifname"], "source_sha256": API_SHA256}


def remote_snapshot():
    """Root reads only fixed app-owned regular journals; no mutation or service call."""
    if sys.platform != "linux" or os.geteuid() != 0:
        fail("Remote snapshot requires Linux sudo reader")
    before = producer()
    directory = Path(LOG_DIRECTORY)
    ds = directory.lstat()
    if directory.resolve() != directory or not stat.S_ISDIR(ds.st_mode) or ds.st_uid != before["uid"] or stat.S_IMODE(ds.st_mode) != 0o700:
        fail("Journal directory ownership or path differs")
    files = {}
    for name, category in FILES.items():
        begin = {"wall_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns()}
        path = directory / name
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            files[name] = {"category": category, "availability": "not_created", "source_path": str(path)}
            continue
        try:
            first = os.fstat(fd)
            if not stat.S_ISREG(first.st_mode) or first.st_uid != before["uid"] or first.st_nlink != 1 or stat.S_IMODE(first.st_mode) != 0o600 or first.st_size > MAX_BYTES:
                fail("Journal type, owner, mode, links or size differs")
            chunks, remaining = [], first.st_size
            while remaining:
                chunk = os.read(fd, min(remaining, 65536))
                if not chunk:
                    fail("Journal truncated during snapshot")
                chunks.append(chunk)
                remaining -= len(chunk)
            last = os.fstat(fd)
            current = path.lstat()
            if (first.st_dev, first.st_ino) != (current.st_dev, current.st_ino) or last.st_size < first.st_size:
                fail("Journal rotated or truncated during snapshot")
            # Validate before bytes cross the SSH boundary, including nested fields.
            prefix, metadata = complete_prefix(name, b"".join(chunks))
            files[name] = {**metadata, "category": category, "availability": "present", "source_path": str(path),
                           "read_started": begin, "read_finished": {"wall_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns()},
                           "source_stat": {"device": first.st_dev, "inode": first.st_ino, "uid": first.st_uid,
                                           "mode": "0600", "size_at_open": first.st_size, "size_after_read": last.st_size,
                                           "mtime_ns_at_open": first.st_mtime_ns},
                           "prefix_base64": base64.b64encode(prefix).decode("ascii")}
        finally:
            os.close(fd)
    if producer() != before:
        fail("Producer changed while snapshotting")
    return {"schema_version": 1, "producer": before, "files": files,
            "target_clock": command(["timedatectl", "show", "--property=Timezone,LocalRTC,NTP,NTPSynchronized"]),
            "target_finished": {"wall_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns()}}


def clock_estimate(samples):
    for sample in samples:
        for key in ("send_wall_ns", "receive_wall_ns", "send_monotonic_ns", "receive_monotonic_ns", "target_wall_ns", "target_monotonic_ns"):
            if type(sample.get(key)) is not int:
                fail("Invalid clock sample")
        duration = sample["receive_monotonic_ns"] - sample["send_monotonic_ns"]
        if duration < 0 or abs((sample["receive_wall_ns"] - sample["send_wall_ns"]) - duration) > 5_000_000:
            fail("Operator wall clock stepped during timing sample")
    best = min(samples, key=lambda s: s["receive_monotonic_ns"] - s["send_monotonic_ns"])
    offset = (best["target_wall_ns"] - (best["send_wall_ns"] + best["receive_wall_ns"]) / 2) / 1e9
    uncertainty = (best["receive_monotonic_ns"] - best["send_monotonic_ns"]) / 2e9
    return {"target_minus_operator_s": offset, "transport_midpoint_uncertainty_s": uncertainty,
            "samples": samples, "absolute_utc_accuracy": "unknown",
            "assumption": "No wall clock step or material offset drift during this bounded capture; RTT/2 is not NTP accuracy. Historical event-time offset stability is not verified."}


def lag_summary(metadata, receive_wall_ns, clock):
    if metadata["first_event_epoch"] is None:
        return None
    offset, uncertainty = clock["target_minus_operator_s"], clock["transport_midpoint_uncertainty_s"]
    newest = receive_wall_ns / 1e9 - (metadata["last_event_epoch"] - offset)
    oldest = receive_wall_ns / 1e9 - (metadata["first_event_epoch"] - offset)
    return {"meaning": "batch_snapshot_available_at_operator_minus_target_request_start",
            "newest_event_s": newest, "oldest_event_s": oldest,
            "newest_interval_s": [newest - uncertainty, newest + uncertainty],
            "oldest_interval_s": [oldest - uncertainty, oldest + uncertainty],
            "stream_delivery_or_detection_latency": "not_measured"}


def validate_producer(identity):
    fields(identity, {"unit", "pid", "process_start_ticks", "uid", "boot_id", "hostname", "management_ip",
                      "management_mac", "management_interface", "source_sha256"})
    if any(identity.get(key) != value for key, value in {
        "unit": UNIT, "hostname": "INTERNAL", "management_ip": TARGET,
        "management_mac": MAC, "source_sha256": API_SHA256
    }.items()):
        fail("Remote producer enrollment differs")
    for key in ("pid", "process_start_ticks", "uid"):
        if type(identity[key]) is not int or identity[key] <= 0:
            fail("Invalid remote process identity")
    identifier(identity["boot_id"])
    if not isinstance(identity["management_interface"], str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", identity["management_interface"]):
        fail("Invalid management interface")


def write_snapshot(output, reply, timing, clock, host_keys):
    """Validate everything before creating new output; bindings never share inputs."""
    if set(reply.get("files", {})) != set(FILES) or reply.get("schema_version") != 1:
        fail("Unexpected remote snapshot file set")
    validate_producer(reply["producer"])
    verified = {}
    for name, category in FILES.items():
        entry = reply["files"][name]
        if entry.get("category") != category or entry.get("source_path") != f"{LOG_DIRECTORY}/{name}":
            fail("Snapshot path or category mismatch")
        if entry.get("availability") == "not_created":
            fields(entry, {"category", "availability", "source_path"})
            verified[name] = (None, dict(entry))
            continue
        if entry.get("availability") != "present":
            fail("Unexpected journal availability")
        fields(entry, {"records", "bytes", "sha256", "dropped_incomplete_tail_bytes",
                       "first_event_epoch", "last_event_epoch", "category", "availability",
                       "source_path", "read_started", "read_finished", "source_stat", "prefix_base64"})
        for key in ("read_started", "read_finished"):
            fields(entry[key], {"wall_ns", "monotonic_ns"})
            if any(type(value) is not int or value < 0 for value in entry[key].values()):
                fail("Invalid journal read timing")
        fields(entry["source_stat"], {"device", "inode", "uid", "mode", "size_at_open",
                                      "size_after_read", "mtime_ns_at_open"})
        source_stat = entry["source_stat"]
        if source_stat["mode"] != "0600" or source_stat["uid"] != reply["producer"]["uid"]:
            fail("Journal stat owner or mode mismatch")
        if any(type(value) is not int or value < 0 for key, value in source_stat.items() if key != "mode"):
            fail("Invalid journal stat metadata")
        raw = base64.b64decode(entry["prefix_base64"], validate=True)
        prefix, metadata = complete_prefix(name, raw)
        if prefix != raw or any(entry.get(key) != value for key, value in metadata.items() if key != "dropped_incomplete_tail_bytes"):
            fail("Snapshot prefix or metadata mismatch")
        if type(entry.get("dropped_incomplete_tail_bytes")) is not int or not 0 <= entry["dropped_incomplete_tail_bytes"] <= MAX_BYTES:
            fail("Invalid tail count")
        clean = {k: v for k, v in entry.items() if k != "prefix_base64"}
        clean["relative_path"] = f"{category}/{name}"
        clean["measured_batch_collection_lag"] = lag_summary(metadata, timing["receive_wall_ns"], clock)
        verified[name] = (raw, clean)
    if not output.is_absolute() or output.exists() or output.parent.resolve() != output.parent or not output.parent.is_dir():
        fail("Output must be a new absolute directory under a canonical existing parent")
    if any((parent / ".git").exists() for parent in (output.parent, *output.parent.parents)):
        fail("Captures must remain outside Git worktrees")
    manifest = {"schema_version": 1, "kind": "readonly_target_journal_snapshot_not_benchmark", "producer": reply["producer"],
                "capture_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "target_clock": reply["target_clock"], "target_finished": reply["target_finished"],
                "transport": {"route": [SOC, TARGET], "host_key_fingerprints": host_keys, "agent_forwarding": False},
                "operator_timing": timing, "clock_estimate": clock,
                "files": {name: metadata for name, (_, metadata) in verified.items()},
                "limitations": ["Sequential files are not a transactional snapshot; append growth is reported.",
                                "Producer identity is checked now, not attributed to historical rows or earlier boots.",
                                "No filtering or GT labels: historical health/setup rows still require run-window selection.",
                                "Windows output inherits the parent ACL; chmod does not establish an owner-only Windows DACL.",
                                "Bindings are separately enrolled enrichment, never feature or attack-state labels.",
                                "SSH pins and hashes establish custody, not an uncompromised source or a signed attestation.",
                                "No synthetic ingest_lag_s or online receive time is created."]}
    output.mkdir(mode=0o700)
    for category in set(FILES.values()):
        (output / category).mkdir(mode=0o700)
    for raw, metadata in verified.values():
        if raw is not None:
            with (output / metadata["relative_path"]).open("xb") as stream:
                os.chmod(stream.name, 0o600)
                stream.write(raw)
    data = (json.dumps(manifest, indent=2, allow_nan=False) + "\n").encode()
    with (output / "manifest.json").open("xb") as stream:
        os.chmod(stream.name, 0o600)
        stream.write(data)
    return hashlib.sha256(data).hexdigest()


def ssh_read(client, command_text, input_bytes=None, limit=MAX_REPLY):
    # perf_counter is monotonic and uses QPC on Windows. GetTickCount64-backed
    # monotonic_ns in Python 3.12 has a ~15.6ms quantum and cannot test 5ms steps.
    send_wall, send_mono = operator_wall_ns(), time.perf_counter_ns()
    stdin, stdout, stderr = client.exec_command(command_text, timeout=30)
    if input_bytes is not None:
        stdin.write(input_bytes)
        stdin.flush()
    stdin.channel.shutdown_write()
    raw = stdout.read(limit + 1)
    code = stdout.channel.recv_exit_status()
    if len(raw) > limit or code:
        fail("Read-only remote command failed; output omitted")
    return raw, {"send_wall_ns": send_wall, "send_monotonic_ns": send_mono,
                 "receive_wall_ns": operator_wall_ns(), "receive_monotonic_ns": time.perf_counter_ns()}


def collect(args):
    if sys.platform != "win32":
        fail("Use the Windows operator host; its private key must never be copied")
    import paramiko
    clients = []
    try:
        def connect(address, sock=None):
            client = paramiko.SSHClient()
            client.load_host_keys(str(args.known_hosts))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(address, username="lab02", key_filename=str(args.key), sock=sock,
                           allow_agent=False, look_for_keys=False, timeout=10, auth_timeout=10, banner_timeout=10)
            clients.append(client)
            return client
        soc = connect(SOC)
        channel = soc.get_transport().open_channel("direct-tcpip", (TARGET, 22), ("192.168.125.1", 0), timeout=10)
        target = connect(TARGET, channel)
        samples = []
        sample_command = "/usr/bin/python3 -c 'import json,time; print(json.dumps(dict(target_wall_ns=time.time_ns(),target_monotonic_ns=time.monotonic_ns())))'"
        for _ in range(3):
            raw, timing = ssh_read(target, sample_command, limit=1024)
            samples.append({**timing, **strict_json(raw)})
        source = Path(__file__).read_bytes()
        raw, timing = ssh_read(target, "sudo -n /usr/bin/python3 - --remote-read", source)
        reply = strict_json(raw)
        for _ in range(3):
            raw, sample_timing = ssh_read(target, sample_command, limit=1024)
            samples.append({**sample_timing, **strict_json(raw)})
        clock = clock_estimate(samples)
        # Detect observed target clock discontinuities against its monotonic clock.
        deltas = [s["target_wall_ns"] - s["target_monotonic_ns"] for s in samples]
        if max(deltas) - min(deltas) > 5_000_000:
            fail("Target wall clock stepped during capture")
        keys = {}
        for address, client in ((SOC, soc), (TARGET, target)):
            key = client.get_transport().get_remote_server_key()
            keys[address] = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        digest = write_snapshot(args.output, reply, timing, clock, keys)
        print(json.dumps({"status": "snapshot_written_not_benchmarked", "manifest_sha256": digest,
                          "output": str(args.output)}, separators=(",", ":")))
    finally:
        for client in reversed(clients):
            client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remote-read", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--collect", action="store_true", help="Explicitly snapshot after the intended real run; never starts traffic")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--known-hosts", type=Path, default=Path(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts"))
    parser.add_argument("--key", type=Path, default=Path(r"C:\Users\prizrak\.ssh\lab02-eve-management"))
    args = parser.parse_args()
    try:
        if args.remote_read:
            print(json.dumps(remote_snapshot(), separators=(",", ":"), allow_nan=False))
        elif args.collect and args.output:
            collect(args)
        else:
            parser.error("Choose explicit --collect --output NEW_PRIVATE_DIRECTORY after a real run")
    except Exception:
        # Unexpected exception strings may contain raw rows or paths to secrets.
        print("Capture rejected; no sensitive diagnostic values emitted.", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
