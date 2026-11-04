"""Offline, hash-pinned measured batch observations; never simulated receipt lag."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import stat
import sys

import capture_observations as capture

LAB = Path(__file__).resolve().parents[2]
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))
from enterprise_context import build_windows

PROXY = "10.10.10.10/32"
SHA = re.compile(r"[a-f0-9]{64}\Z")
# Explicitly retained v1 collector revision for the already published pilot.
# Its timestamps stay unchanged; accepting it does not upgrade their precision.
LEGACY_COLLECTOR_SHA256 = frozenset({"98be83acf7612947db6e443d9c06d8b2fea14459df81ef38647b307f02316a73"})
MANIFEST_KEYS = {"schema_version", "kind", "producer", "capture_source_sha256", "target_clock",
                 "target_finished", "transport", "operator_timing", "clock_estimate", "files", "limitations"}
FILE_KEYS = {"records", "bytes", "sha256", "dropped_incomplete_tail_bytes", "first_event_epoch",
             "last_event_epoch", "category", "availability", "source_path", "read_started",
             "read_finished", "source_stat", "relative_path", "measured_batch_collection_lag"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def finite(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("Expected a finite observation time")
    return float(value)


def canonical(path, *, directory=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("Expected a canonical absolute path without symlinks")
    info = path.lstat()
    if path.is_symlink() or (directory and not stat.S_ISDIR(info.st_mode)):
        raise ValueError("Expected a real directory")
    if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise ValueError("Expected one regular file")
    return path


def read_file(path, maximum):
    path = canonical(path)
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError("Input exceeds its fixed size limit")
    return raw


def outside_git(path):
    if any((parent / ".git").exists() for parent in (path, *path.parents)):
        raise ValueError("Measured captures and outputs must stay outside Git worktrees")


def measured_receipt(manifest):
    timing = manifest["operator_timing"]
    capture.fields(timing, {"send_wall_ns", "send_monotonic_ns", "receive_wall_ns", "receive_monotonic_ns"})
    if any(type(value) is not int or value < 0 for value in timing.values()):
        raise ValueError("Invalid measured operator timing")
    elapsed = timing["receive_monotonic_ns"] - timing["send_monotonic_ns"]
    wall_elapsed = timing["receive_wall_ns"] - timing["send_wall_ns"]
    if elapsed < 0 or abs(wall_elapsed - elapsed) > 5_000_000:
        raise ValueError("Operator clock changed during the measured snapshot")
    recorded = manifest["clock_estimate"]
    capture.fields(recorded, {"target_minus_operator_s", "transport_midpoint_uncertainty_s",
                              "samples", "absolute_utc_accuracy", "assumption"})
    if not isinstance(recorded["samples"], list) or len(recorded["samples"]) != 6:
        raise ValueError("Expected the enrolled six before/after clock samples")
    for sample in recorded["samples"]:
        capture.fields(sample, {"send_wall_ns", "receive_wall_ns", "send_monotonic_ns",
                                "receive_monotonic_ns", "target_wall_ns", "target_monotonic_ns"})
    clock = capture.clock_estimate(recorded["samples"])
    for key in ("target_minus_operator_s", "transport_midpoint_uncertainty_s"):
        if finite(recorded[key]) != clock[key]:
            raise ValueError("Recorded clock estimate does not match its measured samples")
    deltas = [sample["target_wall_ns"] - sample["target_monotonic_ns"] for sample in clock["samples"]]
    if max(deltas) - min(deltas) > 5_000_000 or recorded["absolute_utc_accuracy"] != "unknown":
        raise ValueError("Unstable target clock or unsupported UTC accuracy claim")
    point = timing["receive_wall_ns"] / 1e9 + clock["target_minus_operator_s"]
    uncertainty = clock["transport_midpoint_uncertainty_s"]
    lower, upper = point - uncertainty, point + uncertainty
    if any(not math.isfinite(value) or value < 0 for value in (lower, point, upper)):
        raise ValueError("Negative or invalid measured target receipt epoch")
    return {"point_target_epoch": point, "interval_target_epoch": [lower, upper],
            "used_target_epoch": upper, "target_minus_operator_s": clock["target_minus_operator_s"],
            "transport_midpoint_uncertainty_s": uncertainty,
            "basis": "operator_snapshot_receive_epoch + measured_target_minus_operator_offset + RTT/2_upper_bound",
            "scope": "one sequential batch snapshot; online receive/detection latency not measured"}


def load_capture(root, expected_sha):
    root = canonical(root, directory=True)
    outside_git(root)
    if not isinstance(expected_sha, str) or not SHA.fullmatch(expected_sha):
        raise ValueError("Explicit capture manifest SHA256 is required")
    raw = read_file(root / "manifest.json", 262144)
    if digest(raw) != expected_sha:
        raise ValueError("Capture manifest digest mismatch")
    manifest = capture.strict_json(raw)
    capture.fields(manifest, MANIFEST_KEYS)
    if (type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1
            or manifest["kind"] != "readonly_target_journal_snapshot_not_benchmark"):
        raise ValueError("Unsupported capture manifest")
    capture.validate_producer(manifest["producer"])
    if manifest["capture_source_sha256"] not in LEGACY_COLLECTOR_SHA256 | {digest(Path(capture.__file__).read_bytes())}:
        raise ValueError("Capture was not produced by the enrolled collector source revision")
    capture.fields(manifest["transport"], {"route", "host_key_fingerprints", "agent_forwarding"})
    transport = manifest["transport"]
    if transport["route"] != [capture.SOC, capture.TARGET] or transport["agent_forwarding"] is not False:
        raise ValueError("Unapproved capture transport")
    pins = transport["host_key_fingerprints"]
    if (not isinstance(pins, dict) or set(pins) != {capture.SOC, capture.TARGET}
            or any(not isinstance(value, str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", value) for value in pins.values())):
        raise ValueError("Missing actual capture host-key fingerprints")
    receipt = measured_receipt(manifest)
    if set(manifest["files"]) != set(capture.FILES):
        raise ValueError("Unapproved capture file inventory")
    rows, hashes, present = {}, {}, {category: set() for category in capture.FILES.values()}
    for name, category in capture.FILES.items():
        entry = manifest["files"][name]
        if entry.get("source_path") != f"{capture.LOG_DIRECTORY}/{name}" or entry.get("category") != category:
            raise ValueError("Unapproved target journal path or role")
        if entry.get("availability") == "not_created":
            capture.fields(entry, {"category", "availability", "source_path"})
            rows[name] = []
            continue
        capture.fields(entry, FILE_KEYS)
        if entry["availability"] != "present" or entry["relative_path"] != f"{category}/{name}":
            raise ValueError("Unapproved local capture path")
        raw = read_file(root / category / name, capture.MAX_BYTES)
        if digest(raw) != entry["sha256"]:
            raise ValueError("Raw capture digest mismatch")
        prefix, metadata = capture.complete_prefix(name, raw)
        if prefix != raw or any(entry[key] != value for key, value in metadata.items() if key != "dropped_incomplete_tail_bytes"):
            raise ValueError("Capture prefix or metadata mismatch")
        rows[name] = [capture.strict_json(line) for line in raw.splitlines()]
        hashes[f"{category}/{name}"] = digest(raw)
        present[category].add(name)
    if {item.name for item in root.iterdir()} != {"manifest.json", *present}:
        raise ValueError("Unexpected capture root path")
    for category, names in present.items():
        folder = canonical(root / category, directory=True)
        if {item.name for item in folder.iterdir()} != names:
            raise ValueError("Unknown or missing capture file path")
    return manifest, receipt, rows, hashes


def observed_events(rows):
    events = []
    for name in ("api-access.jsonl", "iam-observations.jsonl"):
        for row in rows[name]:
            source = "http" if name == "api-access.jsonl" else "auth"
            # Per-record content, not a whole growing journal or local path:
            # appending a later request must not rename earlier observations.
            anchor = source + "|" + row["request_id"] + "|" + json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)
            event = {"event_id": source + "-" + digest(anchor.encode())[:24], "source": source,
                     "occurred_epoch": row["time"] if source == "http" else row["timestamp"],
                     "sensor_id": "internal-api", "request_id": row["request_id"], "source_context": {}}
            if source == "http":
                event.update(operation="http_request", result="success" if row["status"] < 400 else "denied",
                             route=row["uri"], method=row["request_method"], status=row["status"],
                             target=row["host"], asset_id=row["host"], subject_id=row["remote_addr"],
                             session_id=row["request_id"], peer_ip=row["remote_addr"],
                             forwarded_for=row.get("http_x_forwarded_for"), bytes=row["body_bytes_sent"],
                             latency_ms=row["request_time"] * 1000)
            else:
                event.update(operation="auth_attempt", result=row["result"], object_id=row["principal_id"],
                             target="identity", asset_id="unknown", subject_id="unknown", peer_ip="unknown",
                             session_id=row["session_id"])
            events.append(event)
    return events


def prepare(root, expected_sha, output, *, trusted_proxy, window_seconds=1):
    if trusted_proxy != PROXY:
        raise ValueError("Explicit enrolled mTLS proxy CIDR 10.10.10.10/32 is required")
    width = finite(window_seconds)
    if width <= 0:
        raise ValueError("Window width must be positive")
    manifest, receipt, rows, hashes = load_capture(root, expected_sha)
    events = observed_events(rows)
    if not events:
        raise ValueError("No measured HTTP/IAM observations")
    origin = min(finite(event["occurred_epoch"]) for event in events)
    if origin < 0:
        raise ValueError("Negative target observation origin")
    received = receipt["used_target_epoch"] - origin
    if received < 0:
        raise ValueError("Measured receipt precedes the observation origin")
    for event in events:
        occurred = finite(event["occurred_epoch"]) - origin
        if occurred < 0 or received < occurred:
            raise ValueError("Measured receipt precedes a target observation; no clamping or retiming")
        event.update(occurred_s=occurred, received_s=received, run_start_epoch=origin)
    events.sort(key=lambda event: (event["occurred_s"], event["event_id"]))
    enrichment = {"bindings": rows["api-bindings.jsonl"]}
    windows = build_windows(events, window_seconds=width, identity_enrichment=enrichment,
                            trusted_proxies=(trusted_proxy,))
    output = Path(output)
    if (not output.is_absolute() or output.exists() or not output.parent.is_dir()
            or output.parent.resolve(strict=True) != output.parent):
        raise ValueError("Output must be a new canonical directory below an existing parent")
    outside_git(output.parent)
    payloads = {"events.jsonl": b"".join((json.dumps(event, separators=(",", ":"), allow_nan=False) + "\n").encode() for event in events),
                "identity-enrichment.json": (json.dumps(enrichment, indent=2, allow_nan=False) + "\n").encode(),
                "windows.jsonl": b"".join((json.dumps(window, separators=(",", ":"), allow_nan=False) + "\n").encode() for window in windows)}
    record = {"schema_version": 1, "kind": "measured_batch_windows_not_online_benchmark",
              "capture_manifest_sha256": expected_sha, "capture_source_sha256": manifest["capture_source_sha256"],
              "adapter_source_sha256": digest(Path(__file__).read_bytes()), "raw_files_sha256": hashes,
              "producer": manifest["producer"], "receipt": receipt, "run_start_epoch": origin,
              "origin_basis": "minimum original target observation epoch across verified API/IAM rows; no GT",
              "window_seconds": width, "windowing_basis": "build_windows buckets by actual batch receipt time, not reconstructed online arrivals",
              "trusted_proxy": trusted_proxy, "event_count": len(events), "window_count": len(windows),
              "identity_enrichment_role": "separate target-issued bindings; IP alone grants no identity",
              "files_sha256": {name: digest(raw) for name, raw in payloads.items()},
              "limits": ["One target clock domain; historical offset stability and absolute UTC accuracy remain unverified.",
                         "Batch receipt upper bound is not online sensor delivery or detection latency.",
                         "Sequential journal snapshots may contain unmatched concurrent rows; unresolved correlation is retained.",
                         "Original target occurrence epochs are preserved in events; windows keep the existing runtime projection.",
                         "No scenario, state label, GT, learner fitting or threshold change is introduced."]}
    output.mkdir(mode=0o700)
    for name, raw in payloads.items():
        with (output / name).open("xb") as stream:
            stream.write(raw)
    raw = (json.dumps(record, indent=2, allow_nan=False) + "\n").encode()
    with (output / "manifest.json").open("xb") as stream:
        stream.write(raw)
    return {"status": "measured_batch_windows_written", "output": str(output),
            "manifest_sha256": digest(raw), "events": len(events), "windows": len(windows)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-directory", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--trusted-proxy", required=True, choices=(PROXY,))
    parser.add_argument("--window-seconds", type=float, default=1)
    args = parser.parse_args()
    try:
        result = prepare(args.capture_directory, args.manifest_sha256, args.output,
                         trusted_proxy=args.trusted_proxy, window_seconds=args.window_seconds)
    except Exception:
        print("Measured preparation refused; no sensitive input values emitted.", file=sys.stderr)
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
