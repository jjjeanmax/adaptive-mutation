"""Explicit read-only V2 capture with pinned SSH custody and real first receipt."""
from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import time

import api_contract as contract

SOC, TARGET = "192.168.125.20", "10.10.40.5"
RELEASE = Path("/opt/lab02-services-v2/release-v2")
LOG_PARENT = Path("/var/lib/lab02-api-v2")
UNIT = "lab02-api-v2.service"
MAX_BYTES = 8 * 1024 * 1024
FILES = {"producer.json", "requests.jsonl", "registry.json", "issuer.pub"}


def canonical(path, *, directory=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path or path.is_symlink():
        raise ValueError("canonical paths without links required")
    info = path.lstat()
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("real directory required")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("single regular file required")
    return path


def read(path, maximum=MAX_BYTES):
    path = canonical(path)
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError("capture size bound exceeded")
    return raw


def private_output(path):
    path = Path(path)
    if not path.is_absolute() or path.exists() or canonical(path.parent, directory=True) != path.parent:
        raise ValueError("new absolute output below existing canonical parent required")
    if any((parent / ".git").exists() for parent in (path.parent, *path.parent.parents)):
        raise ValueError("measured payloads must remain outside Git")
    return path


def clock_mapping(samples):
    if not isinstance(samples, list) or len(samples) != 6:
        raise ValueError("six measured before/after clock samples required")
    candidates, target_deltas, operator_deltas = [], [], []
    for sample in samples:
        contract.fields(sample, {"send_wall_ns", "receive_wall_ns", "send_monotonic_ns", "receive_monotonic_ns", "target_wall_ns", "target_monotonic_ns"})
        if any(type(value) is not int or value < 0 for value in sample.values()):
            raise ValueError("invalid real clock sample")
        elapsed = sample["receive_monotonic_ns"] - sample["send_monotonic_ns"]
        wall = sample["receive_wall_ns"] - sample["send_wall_ns"]
        if elapsed < 0 or abs(wall - elapsed) > 5_000_000:
            raise ValueError("operator clock stepped")
        offset = (sample["send_wall_ns"] + sample["receive_wall_ns"]) / 2e9 - sample["target_wall_ns"] / 1e9
        candidates.append((elapsed, offset))
        target_deltas.append(sample["target_wall_ns"] - sample["target_monotonic_ns"])
        operator_deltas.extend((sample["send_wall_ns"] - sample["send_monotonic_ns"], sample["receive_wall_ns"] - sample["receive_monotonic_ns"]))
    if max(target_deltas) - min(target_deltas) > 5_000_000 or max(operator_deltas) - min(operator_deltas) > 5_000_000:
        raise ValueError("target or reference clock stepped between samples")
    elapsed, offset = min(candidates)
    return {"target_to_reference_offset_s": offset, "midpoint_uncertainty_s": elapsed / 2e9,
            "basis": "minimum_measured_RTT_midpoint", "absolute_utc_accuracy": "unknown"}


def actual_receipt(timing):
    contract.fields(timing, {"send_wall_ns", "receive_wall_ns", "send_monotonic_ns", "receive_monotonic_ns"})
    if any(type(value) is not int or value < 0 for value in timing.values()):
        raise ValueError("actual operator acquisition receipt required")
    elapsed = timing["receive_monotonic_ns"] - timing["send_monotonic_ns"]
    if elapsed < 0 or abs(timing["receive_wall_ns"] - timing["send_wall_ns"] - elapsed) > 5_000_000:
        raise ValueError("acquisition clock discontinuity")
    return timing["receive_wall_ns"] / 1e9


def validate_acquisition(samples, timing):
    mapping, received = clock_mapping(samples), actual_receipt(timing)
    # The estimate must bracket this exact acquisition, not an unrelated run.
    if (any(s["receive_wall_ns"] > timing["send_wall_ns"] for s in samples[:3])
            or any(s["send_wall_ns"] < timing["receive_wall_ns"] for s in samples[3:])
            or any(a["receive_wall_ns"] > b["send_wall_ns"] for a, b in zip(samples, samples[1:]))):
        raise ValueError("clock measurements do not bracket actual acquisition")
    deltas = [s["send_wall_ns"] - s["send_monotonic_ns"] for s in samples]
    deltas.extend((timing["send_wall_ns"] - timing["send_monotonic_ns"], timing["receive_wall_ns"] - timing["receive_monotonic_ns"]))
    if max(deltas) - min(deltas) > 5_000_000:
        raise ValueError("reference clock changed around actual acquisition")
    return mapping, received


def _command(arguments):
    result = subprocess.run(arguments, capture_output=True, timeout=5, check=False)
    if result.returncode:
        raise ValueError("read-only source inspection failed")
    return result.stdout


def _protected(path, owner, mode):
    path = canonical(path)
    info = path.stat()
    if info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode:
        raise ValueError("unapproved source owner/mode")
    for parent in path.parents:
        ancestor = canonical(parent, directory=True).stat()
        if ancestor.st_uid not in {0, owner} or ancestor.st_mode & 0o022:
            raise ValueError("unprotected source ancestor")
    return read(path)


def remote_snapshot(case, producer_id, pins):
    """Runs read-only on INTERNAL. Current process attribution, never historical."""
    if os.name != "posix" or os.geteuid() != 0:
        raise ValueError("protected target acquisition requires root")
    import pwd
    contract.fields(pins, {"producer_sources", "capture_source_sha256"})
    if contract.digest(Path(__file__).read_bytes()) != pins["capture_source_sha256"]:
        raise ValueError("collector source not separately enrolled")
    folder = LOG_PARENT / contract.identifier(case) / contract.identifier(producer_id)
    canonical(folder, directory=True)
    owner = pwd.getpwnam("lab02api").pw_uid
    metadata_raw = _protected(folder / "producer.json", owner, 0o600)
    metadata = contract.strict_json(metadata_raw)
    contract.validate_metadata(metadata, pins["producer_sources"])
    if metadata["case_id"] != case or metadata["producer_id"] != producer_id:
        raise ValueError("wrong producer case")
    systemd = _command(["/usr/bin/systemctl", "show", UNIT, "--property=MainPID,ActiveState,SubState,User", "--no-pager"]).decode()
    unit = dict(line.split("=", 1) for line in systemd.splitlines() if "=" in line)
    if unit != {"MainPID": str(metadata["pid"]), "ActiveState": "active", "SubState": "running", "User": "lab02api"}:
        raise ValueError("producer unit identity mismatch")
    process = Path("/proc") / str(metadata["pid"])
    argv = (process / "cmdline").read_bytes().split(b"\0")
    if argv[-1:] == [b""]:
        argv.pop()
    if (len(argv) < 4 or argv[:2] != [b"/usr/bin/python3", str(RELEASE / "corporate_api_v2.py").encode()]
            or b"--case-id" not in argv or argv[argv.index(b"--case-id") + 1].decode() != case
            or process.stat().st_uid != owner or (process / "root").resolve() != Path("/")
            or (process / "exe").resolve() != Path("/usr/bin/python3").resolve()
            or (process / "ns/net").stat().st_ino != Path("/proc/1/ns/net").stat().st_ino
            or metadata["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()):
        raise ValueError("wrong native producer process/namespace")
    for name, filename in (("base", "corporate_api_base.py"), ("wrapper", "corporate_api_v2.py"), ("contract", "api_contract.py"), ("authz", "authz_context.py")):
        if contract.digest(_protected(RELEASE / filename, 0, 0o644)) != pins["producer_sources"][name]:
            raise ValueError("native source digest mismatch")
    registry_path, public_path = Path("/etc/lab02-api-v2/registry.json"), Path("/etc/lab02-api-v2/issuer.pub")
    registry = contract.authz.load_registry(registry_path, public_path, expected_issuer=metadata["issuer_id"],
        expected_public_key_sha256=metadata["public_key_sha256"])
    if registry.registry_sha256 != metadata["registry_sha256"]:
        raise ValueError("registry changed since case startup")
    raw = _protected(folder / "requests.jsonl", owner, 0o600)
    end = raw.rfind(b"\n") + 1
    complete, tail = raw[:end], len(raw) - end
    rows = [contract.strict_json(line) for line in complete.splitlines()]
    contract.admit_rows(rows, metadata, registry, expected_sources=pins["producer_sources"])
    # Recheck MainPID after the sequential read; no attribution across restart.
    if _command(["/usr/bin/systemctl", "show", UNIT, "--property=MainPID", "--value"]).decode().strip() != str(metadata["pid"]):
        raise ValueError("producer restarted during acquisition")
    payloads = {"producer.json": metadata_raw, "requests.jsonl": complete,
                "registry.json": read(registry_path, 65536), "issuer.pub": read(public_path, 16384)}
    return {"schema_version": 2, "kind": "readonly_api_authorization_source_snapshot_v2",
            "producer": metadata, "pins": pins, "unit": UNIT, "source_directory": str(folder),
            "dropped_incomplete_tail_bytes": tail, "files_base64": {name: base64.b64encode(value).decode() for name, value in payloads.items()}}


def write_snapshot(output, reply, timing, samples, host_keys):
    contract.fields(reply, {"schema_version", "kind", "producer", "pins", "unit", "source_directory", "dropped_incomplete_tail_bytes", "files_base64"})
    if reply["schema_version"] != 2 or reply["kind"] != "readonly_api_authorization_source_snapshot_v2" or reply["unit"] != UNIT:
        raise ValueError("wrong V2 snapshot")
    pins = reply["pins"]
    contract.fields(pins, {"producer_sources", "capture_source_sha256"})
    if pins["capture_source_sha256"] != contract.digest(Path(__file__).read_bytes()):
        raise ValueError("capture source mismatch")
    contract.validate_metadata(reply["producer"], pins["producer_sources"])
    expected_dir = LOG_PARENT / reply["producer"]["case_id"] / reply["producer"]["producer_id"]
    if reply["source_directory"] != expected_dir.as_posix():
        raise ValueError("unapproved source directory")
    if set(reply["files_base64"]) != FILES or set(host_keys) != {SOC, TARGET}:
        raise ValueError("unexpected payload or SSH custody")
    if any(not isinstance(value, str) or not __import__("re").fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", value) for value in host_keys.values()):
        raise ValueError("actual pinned SSH fingerprints required")
    payloads = {name: base64.b64decode(value, validate=True) for name, value in reply["files_base64"].items()}
    if sum(map(len, payloads.values())) > MAX_BYTES or contract.strict_json(payloads["producer.json"]) != reply["producer"]:
        raise ValueError("payload size/producer mismatch")
    manifest = {key: value for key, value in reply.items() if key != "files_base64"}
    mapping, received = validate_acquisition(samples, timing)
    manifest.update(operator_timing=timing, clock_samples=samples, clock_mapping=mapping,
        reference_received_epoch=received,
        transport={"route": [SOC, TARGET], "host_key_fingerprints": host_keys, "agent_forwarding": False},
        files_sha256={name: contract.digest(raw) for name, raw in payloads.items()})
    output = private_output(output)
    output.mkdir(mode=0o700)
    for name, raw in {**payloads, "manifest.json": contract.encode(manifest) + b"\n"}.items():
        with (output / name).open("xb") as stream:
            os.chmod(stream.name, 0o600);stream.write(raw)
    return contract.digest((output / "manifest.json").read_bytes())


def _wall_ns():
    if sys.platform != "win32":
        return time.time_ns()
    import ctypes
    value = ctypes.c_uint64()
    ctypes.windll.kernel32.GetSystemTimePreciseAsFileTime(ctypes.byref(value))
    return value.value * 100 - 11644473600000000000


def _ssh_read(client, command, limit=12 * 1024 * 1024):
    timing = {"send_wall_ns": _wall_ns(), "send_monotonic_ns": time.perf_counter_ns()}
    stdin, stdout, stderr = client.exec_command(command, timeout=30)
    stdin.channel.shutdown_write()
    raw = stdout.read(limit + 1)
    code = stdout.channel.recv_exit_status()
    timing.update(receive_wall_ns=_wall_ns(), receive_monotonic_ns=time.perf_counter_ns())
    if code or len(raw) > limit:
        raise ValueError("read-only capture command failed; sensitive output omitted")
    return raw, timing


def remote_snapshot_command(case, producer, pins):
    """POSIX remote argv even when the operator's Path uses Windows syntax."""
    case, producer = contract.identifier(case), contract.identifier(producer)
    encoded = base64.b64encode(contract.encode(pins)).decode()
    return shlex.join(["sudo", "-n", "/usr/bin/python3", "-B", (RELEASE / "capture_observations_v2.py").as_posix(),
                       "--remote-read", "--case-id", case, "--producer-id", producer, "--pins-base64", encoded])


def collect(args):
    if sys.platform != "win32":
        raise ValueError("capture runs on Windows; do not copy its private key")
    import paramiko
    pins = contract.strict_json(read(args.pins, 16384))
    case, producer = contract.identifier(args.case_id), contract.identifier(args.producer_id)
    clients = []
    try:
        def connect(host, sock=None):
            client = paramiko.SSHClient();client.load_host_keys(str(args.known_hosts))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(host, username="lab02", key_filename=str(args.key), sock=sock, allow_agent=False,
                           look_for_keys=False, timeout=10, auth_timeout=10, banner_timeout=10)
            clients.append(client);return client
        soc = connect(SOC)
        channel = soc.get_transport().open_channel("direct-tcpip", (TARGET, 22), ("192.168.125.1", 0), timeout=10)
        target = connect(TARGET, channel)
        samples = []
        query = "/usr/bin/python3 -c 'import json,time;print(json.dumps(dict(target_wall_ns=time.time_ns(),target_monotonic_ns=time.monotonic_ns())))'"
        def sample():
            raw, timing = _ssh_read(target, query, 1024)
            samples.append({**timing, **contract.strict_json(raw)})
        for _ in range(3):sample()
        command = remote_snapshot_command(case, producer, pins)
        raw, timing = _ssh_read(target, command)
        for _ in range(3):sample()
        keys = {host: "SHA256:" + base64.b64encode(__import__("hashlib").sha256(client.get_transport().get_remote_server_key().asbytes()).digest()).decode().rstrip("=")
                for host, client in ((SOC, soc), (TARGET, target))}
        return write_snapshot(args.output, contract.strict_json(raw), timing, samples, keys)
    finally:
        for client in reversed(clients):client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remote-read", action="store_true")
    parser.add_argument("--case-id", required=True);parser.add_argument("--producer-id", required=True)
    parser.add_argument("--pins", type=Path);parser.add_argument("--pins-base64")
    parser.add_argument("--collect", action="store_true");parser.add_argument("--output", type=Path)
    parser.add_argument("--known-hosts", type=Path, default=Path(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts"))
    parser.add_argument("--key", type=Path, default=Path(r"C:\Users\prizrak\.ssh\lab02-eve-management"))
    args = parser.parse_args()
    if args.remote_read and args.pins_base64 and not args.collect:
        print(contract.encode(remote_snapshot(args.case_id, args.producer_id, contract.strict_json(base64.b64decode(args.pins_base64, validate=True)))).decode())
    elif args.collect and args.pins and args.output and not args.remote_read:
        print(contract.encode({"status": "snapshot_written_not_benchmarked", "manifest_sha256": collect(args)}).decode())
    else:
        parser.error("choose explicit remote read or collect with pinned source/output")


if __name__ == "__main__":
    main()
