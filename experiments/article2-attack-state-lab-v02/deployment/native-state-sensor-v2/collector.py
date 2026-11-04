#!/usr/bin/python3
"""Independent root native-v2 capture; no context signing, stimulus or labels."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from native_v2_contract import (CONFIG, IDENTIFIER, LAB, PUBLIC_KEY, REGISTRY, TRANSPORT, UNIT, canonical,
    load_base, public_enrollment, registry_reference, secure_file, sha, strict_json, validate_enrollment)

if (LAB / "authz_context.py").is_file() and str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import authz_context

KIND = "root_native_authorization_capture_v2"
RAW_NAMES = {"capture.json", "journal.jsonl", "audit.log", "native-enrollment.json",
             "signed-registry.json", "issuer.pub", "context-enrollment.json"}
MAX_FILE = 32 * 1024 * 1024


def status():
    result = subprocess.run(["/usr/sbin/auditctl", "-s"], check=True, capture_output=True, text=True, timeout=5)
    fields = dict(line.split(None, 1) for line in result.stdout.splitlines() if len(line.split(None, 1)) == 2)
    if fields.get("enabled") != "1" or fields.get("lost") != "0" or fields.get("backlog") != "0" or int(fields.get("pid", "0")) <= 0:
        raise ValueError("native-v2 root capture requires already active audit with zero loss/backlog")
    return fields


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def snapshot():
    enrollment_raw, enrollment_meta = secure_file(CONFIG)
    enrollment = validate_enrollment(strict_json(enrollment_raw))
    registry_raw, registry_meta = secure_file(REGISTRY)
    public_raw, public_meta = secure_file(PUBLIC_KEY, 4096)
    registry = authz_context.verify_registry(registry_raw, public_raw,
        expected_issuer=enrollment["issuer_id"], expected_public_key_sha256=enrollment["public_key_sha256"])
    return enrollment, registry, {"signed-registry.json": registry_raw, "issuer.pub": public_raw,
        # Enrollment contains only root policy/header paths and public pins,
        # never private key bytes. Keep its ORIGINAL bytes for custody replay.
        "context-enrollment.json": enrollment_raw}, {
        "context_enrollment": enrollment_meta, "signed_registry": registry_meta, "issuer_public_key": public_meta}


def capture(output: Path, seconds: int):
    if os.geteuid() != 0 or not 1 <= seconds <= 120:raise ValueError("bounded root native-v2 capture required")
    base = load_base("contract.py", runtime=True)
    native_raw, _ = secure_file(Path(TRANSPORT))
    native = base.validate_config(strict_json(native_raw))
    enrollment, registry, protected, before_custody = snapshot()
    if enrollment["asset_id"] != native["asset_id"]:raise ValueError("native-v2 source/context asset mismatch")
    output.mkdir(mode=0o700, exist_ok=False)
    audit_path = Path("/var/log/audit/audit.log")
    initial = status(); before = audit_path.stat()
    start, start_mono = time.time(), time.monotonic_ns()
    boot = base.process_identity()["boot_id"]
    print(json.dumps({"status": "native_authorization_capture_ready_v2", "asset_id": native["asset_id"],
                      "boot_id": boot, "native_start_epoch": start, "registry_sha256": registry.registry_sha256,
                      "public_key_sha256": registry.public_key_sha256}), flush=True)
    time.sleep(seconds)
    end, end_mono = time.time(), time.monotonic_ns()
    final = status(); after = audit_path.stat()
    _, registry_after, protected_after, after_custody = snapshot()
    if protected != protected_after or before_custody != after_custody or registry_reference(registry) != registry_reference(registry_after):
        raise ValueError("protected authorization publication changed during native-v2 capture")
    if (before.st_ino != after.st_ino or before.st_dev != after.st_dev or after.st_size < before.st_size
            or after.st_size - before.st_size > MAX_FILE or initial["lost"] != final["lost"]
            or abs((end - start) - (end_mono - start_mono) / 1e9) > .05):
        raise ValueError("native-v2 audit rotation/loss/size or wall-clock step")
    with audit_path.open("rb") as stream:
        stream.seek(before.st_size); audit = stream.read(after.st_size - before.st_size)
    if len(audit) != after.st_size - before.st_size:raise ValueError("native-v2 independent audit slice incomplete")
    journal = subprocess.run(["/usr/bin/journalctl", "--unit", UNIT, "--output=json", "--no-pager",
        f"--since=@{start:.6f}", f"--until=@{end:.6f}"], check=True, capture_output=True, timeout=10).stdout
    if len(journal) > MAX_FILE:raise ValueError("native-v2 journal exceeds capture bound")
    native_enrollment = {key: native[key] for key in ("asset_id", "uid", "python_executable", "fixture_sha256", "allowed_peers")}
    native_enrollment["clock_ticks"] = os.sysconf("SC_CLK_TCK")
    files = {**protected, "journal.jsonl": journal, "audit.log": audit,
             "native-enrollment.json": canonical(native_enrollment) + b"\n"}
    artifacts = []
    for name, raw in files.items():
        write_new(output / name, raw)
        artifacts.append({"path": name, "sha256": sha(raw), "bytes": len(raw)})
    manifest = {"schema_version": 2, "kind": KIND, "native_unit": UNIT, "journal_identifier": IDENTIFIER,
                "asset_id": native["asset_id"], "boot_id": boot,
                "native_start_epoch": start, "native_end_epoch": end,
                "native_start_monotonic_ns": start_mono, "native_end_monotonic_ns": end_mono,
                "audit_device": before.st_dev, "audit_inode": before.st_ino,
                "audit_start_offset": before.st_size, "audit_end_offset": after.st_size,
                "audit_initial_status": initial, "audit_final_status": final,
                "registry_reference": registry_reference(registry),
                "protected_custody_before": before_custody, "protected_custody_after": after_custody,
                "artifacts": artifacts}
    write_new(output / "capture.json", canonical(manifest) + b"\n")
    return output / "capture.json"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True); parser.add_argument("--seconds", type=int, required=True)
    args = parser.parse_args(); print(capture(args.output, args.seconds))
