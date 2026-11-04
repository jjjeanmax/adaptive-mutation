#!/usr/bin/python3
"""Privileged, bounded native capture and offline projection. Nothing on import.

Run capture on EACH producer, with collection started before the experiment.
This module never calls an attacker/controller endpoint or emits ground truth.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

from contract import CONFIG, UNIT, finite_epoch, process_identity, trusted_file, validate_config
from evidence import clock_calibration, parse_audit, project

MAX_CAPTURE = 32 * 1024 * 1024


def exclusive_write(path: Path, content: bytes) -> None:
    # O_EXCL also refuses existing symlinks; offline conversion is portable to
    # Windows, where the operator must provide the private parent ACL.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def audit_status() -> dict:
    result = subprocess.run(["/usr/sbin/auditctl", "-s"], check=True, capture_output=True,
                            timeout=5, env={"PATH": "/usr/sbin:/usr/bin:/bin", "LANG": "C"})
    fields = dict(line.split(None, 1) for line in result.stdout.decode().splitlines() if len(line.split(None, 1)) == 2)
    if fields.get("enabled") not in {"1", "2"} or int(fields.get("pid", "0")) <= 0:
        raise ValueError("active kernel audit and an audit daemon are required")
    for key in ("lost", "backlog"):
        if key not in fields or not fields[key].isdigit():
            raise ValueError("kernel audit loss/backlog counters missing")
    return fields


def capture(output: Path, seconds: int) -> Path:
    if os.geteuid() != 0 or not 1 <= seconds <= 120:
        raise ValueError("capture requires root and a duration of 1..120 seconds")
    trusted_file(CONFIG)
    config = validate_config(json.loads(Path(CONFIG).read_text()))
    # Existing private PKI is not read: only the fixed nonsecret enrollment.
    enrollment = {key: config[key] for key in
                  ("asset_id", "uid", "python_executable", "fixture_sha256", "allowed_peers")}
    enrollment["clock_ticks"] = os.sysconf("SC_CLK_TCK")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    audit_path = Path("/var/log/audit/audit.log")
    audit_initial = audit_status()
    if int(audit_initial["lost"]) != 0 or int(audit_initial["backlog"]) != 0:
        raise ValueError("kernel audit already reports loss/backlog; diagnose without resetting counters")
    audit_before = audit_path.stat()
    start_epoch, start_mono = time.time(), time.monotonic_ns()
    boot = process_identity()["boot_id"]
    print(json.dumps({"status": "capture_ready", "asset_id": config["asset_id"],
                      "native_start_epoch": start_epoch, "boot_id": boot}), flush=True)
    # Sleep is bounded to the explicitly requested observation duration. This
    # captures existing producer/audit output; it does not drive a scenario.
    time.sleep(seconds)
    end_epoch, end_mono = time.time(), time.monotonic_ns()
    audit_final = audit_status()
    if audit_initial["lost"] != audit_final["lost"] or int(audit_final["backlog"]) != 0:
        raise ValueError("kernel audit lost/pending records; no successful capture manifest emitted")
    if abs((end_epoch - start_epoch) - (end_mono - start_mono) / 1e9) > .05:
        raise ValueError("native wall/monotonic clocks stepped during capture")
    audit_after = audit_path.stat()
    if audit_before.st_ino != audit_after.st_ino or audit_after.st_size < audit_before.st_size:
        raise ValueError("audit rotated/truncated during capture; retain partial raw data and retry a new run")
    if audit_after.st_size - audit_before.st_size > MAX_CAPTURE:
        raise ValueError("audit capture exceeds its fixed bound")
    with audit_path.open("rb") as stream:
        stream.seek(audit_before.st_size)
        raw_audit = stream.read(MAX_CAPTURE + 1)
    journal = subprocess.run(["/usr/bin/journalctl", "--unit", UNIT, "--output=json", "--no-pager",
                              f"--since=@{start_epoch:.6f}", f"--until=@{end_epoch:.6f}"],
                             check=True, capture_output=True, timeout=10,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    if len(journal.stdout) > MAX_CAPTURE:
        raise ValueError("native journal capture exceeds its fixed bound")
    names = {"journal.jsonl": journal.stdout, "audit.log": raw_audit,
             "enrollment.json": json_bytes(enrollment)}
    artifacts = []
    for name, content in names.items():
        exclusive_write(output / name, content)
        artifacts.append({"path": name, "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)})
    manifest = {"schema_version": 1, "collector": "root-native-journal-audit-v1",
                "asset_id": config["asset_id"], "boot_id": boot,
                "native_start_epoch": start_epoch, "native_end_epoch": end_epoch,
                "native_start_monotonic_ns": start_mono, "native_end_monotonic_ns": end_mono,
                "audit_device": audit_before.st_dev, "audit_inode": audit_before.st_ino,
                "audit_start_offset": audit_before.st_size, "audit_end_offset": audit_after.st_size,
                "audit_initial_status": audit_initial, "audit_final_status": audit_final,
                "artifacts": artifacts}
    path = output / "raw-capture.json"
    exclusive_write(path, json_bytes(manifest))
    return path


def load_capture(manifest_path: Path) -> tuple[dict, list[dict], list[dict], dict]:
    if manifest_path.stat().st_size > 65536:
        raise ValueError("raw manifest exceeds its bound")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("collector") != "root-native-journal-audit-v1" or manifest.get("schema_version") != 1:
        raise ValueError("unexpected raw native collector")
    names = {}
    for artifact in manifest["artifacts"]:
        name = artifact["path"]
        if name not in {"journal.jsonl", "audit.log", "enrollment.json"} or name in names:
            raise ValueError("raw capture paths must be fixed unique sibling files")
        path = manifest_path.parent / name
        if path.is_symlink() or path.stat().st_size > MAX_CAPTURE:
            raise ValueError("raw capture is linked or oversized")
        content = path.read_bytes()
        if len(content) != artifact["bytes"] or hashlib.sha256(content).hexdigest() != artifact["sha256"]:
            raise ValueError("raw capture digest differs from the independent manifest")
        names[name] = content
    if set(names) != {"journal.jsonl", "audit.log", "enrollment.json"}:
        raise ValueError("native journal, audit and enrollment are all required")
    journal = [json.loads(line) for line in names["journal.jsonl"].decode().splitlines() if line]
    # stderr and parent exception diagnostics remain in raw journal, but are not
    # native outcome claims. A malformed purported producer record is refused.
    journal = [row for row in journal if row.get("SYSLOG_IDENTIFIER") == "lab02-native-state"]
    enrollment = json.loads(names["enrollment.json"])
    if enrollment["asset_id"] != manifest["asset_id"]:
        raise ValueError("raw capture enrollment and asset disagree")
    # Split only LF: str.splitlines() also splits audit ENRICHED's ASCII GS and
    # would lose original physical record bytes/order from provenance.
    return manifest, journal, parse_audit(names["audit.log"].decode().split("\n")), enrollment


def convert(manifest_path: Path, calibration_path: Path, output: Path, run_start_epoch: float,
            *, include_collection: bool = False) -> Path:
    manifest, journal, audit, enrollment = load_capture(manifest_path)
    calibration = json.loads(calibration_path.read_text())
    clock = clock_calibration(calibration, enrollment["asset_id"], manifest["boot_id"])
    if not clock["valid_raw_start_epoch"] <= manifest["native_start_epoch"] <= manifest["native_end_epoch"] <= clock["valid_raw_end_epoch"]:
        raise ValueError("the whole native capture must be bracketed by measured clocks")
    facts, provenance = project(journal, audit, enrollment, calibration, include_collection=include_collection,
                                capture_context=manifest)
    if not facts:
        raise ValueError("no independently corroborated native observations; no successful result emitted")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    groups = {}
    for event in facts:
        groups.setdefault(event["sensor_id"], []).append(event)
    captures = []
    for sensor_id, observations in groups.items():
        name = sensor_id + ".native.jsonl"
        content = b"".join(json_bytes(event).replace(b"\n", b"") + b"\n" for event in observations)
        exclusive_write(output / name, content)
        # Reference-axis capture time comes ONLY from measured clock mapping.
        offset = provenance[0]["clock_offset_s"]
        captured_at = manifest["native_end_epoch"] + offset
        if any(not run_start_epoch <= event["occurred_epoch"] <= captured_at for event in observations):
            raise ValueError("mapped native facts fall outside the measured run/capture bounds")
        captures.append({"sensor_id": sensor_id, "asset_id": enrollment["asset_id"],
                         "source": observations[0]["source"], "path": name,
                         "sha256": hashlib.sha256(content).hexdigest(), "captured_at_epoch": captured_at})
    exclusive_write(output / "provenance.jsonl", b"".join(json.dumps(row, sort_keys=True).encode() + b"\n" for row in provenance))
    exclusive_write(output / "conversion.json", json_bytes({"schema_version": 1,
                    "raw_capture_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
                    "converter_source_sha256": {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                                                for name in ("collector.py", "evidence.py", "contract.py")},
                    "raw_clock_calibration": calibration,
                    "provenance_sha256": hashlib.sha256((output / "provenance.jsonl").read_bytes()).hexdigest(),
                    "include_collection": include_collection,
                    "limitation": "No proof of malicious intent, initial exploitation, or remote delivery completion."}))
    collector = {"schema_version": 1, "collector_id": "lab02-target-native-collector",
                 "run_start_epoch": finite_epoch(run_start_epoch), "captures": captures}
    path = output / "collector.json"
    exclusive_write(path, json_bytes(collector))
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    live = sub.add_parser("capture")
    live.add_argument("--output", type=Path, required=True)
    live.add_argument("--seconds", type=int, required=True)
    offline = sub.add_parser("convert")
    offline.add_argument("--manifest", type=Path, required=True)
    offline.add_argument("--calibration", type=Path, required=True)
    offline.add_argument("--output", type=Path, required=True)
    offline.add_argument("--run-start-epoch", type=float, required=True)
    offline.add_argument("--include-collection", action="store_true",
                         help="Emit audited LOCAL collection only; requires a new explicit native collection profile.")
    args = parser.parse_args()
    if args.mode == "capture":
        print(capture(args.output, args.seconds))
    else:
        print(convert(args.manifest, args.calibration, args.output, args.run_start_epoch,
                      include_collection=args.include_collection))


if __name__ == "__main__":
    main()
