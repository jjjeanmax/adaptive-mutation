"""Self-contained native-v2 preparation and independent teacher readmission.

Public API: prepare(...) returns the usual reservation dictionary;
load_prepared(...) returns windows, profile, native snapshot, manifest and the
shared typed ContextAdmission. No producer/prepared flag is a typed assessment.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys
import tempfile

from native_v2_contract import LAB, canonical, load_base, sha, strict_json
from native_v2_context import RAW_NAMES, derive, fields, finite, read_source

if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import corporate_train as io
from authorization_evidence import verified_context_admission
from enterprise_context import load_native_evidence, admit_native_windows, validate_native_windows

KIND = "measured_native_authorization_snapshot_first_receipts_v2"
INDEX_KIND = "independently_pinned_native_authorization_inputs_v2"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}\Z")


def name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):raise ValueError("native-v2 fixed sibling filename required")
    return value


def read(root, filename, digest, limit=32*1024*1024):
    filename = name(filename)
    return read_pinned(Path(root) / filename, digest, limit,
        allow_empty=re.fullmatch(r"source-\d{3}-(?:journal\.jsonl|audit\.log)", filename) is not None)


def read_pinned(path, digest, limit, *, allow_empty=False):
    # Idle independently captured assets may have no matching Journal/audit
    # bytes. Only those two explicitly reserved raw streams permit zero bytes;
    # original custody, SHA, canonical path, regular-file and link checks stay.
    if not allow_empty:return io._read(path, digest, limit)
    if not io._digest(digest):raise ValueError("explicit raw-byte SHA256 pin required")
    path = io._canonical(path)
    if not 0 <= path.stat().st_size <= limit:raise ValueError("bounded native raw stream required")
    raw = path.read_bytes()
    if len(raw) > limit or sha(raw) != digest:raise ValueError("input checksum mismatch")
    return raw


def reconstruct(root, manifest, profile):
    sources = []
    used = {"profile.json", "windows.jsonl", "collector.json", "context-enrichment.json", "native-provenance.json"}
    for descriptor in manifest["sources"]:
        fields(descriptor, {"raw_files", "clock_file", "receipt_file"})
        if not isinstance(descriptor["raw_files"], dict) or set(descriptor["raw_files"]) != RAW_NAMES:
            raise ValueError("native-v2 prepared source requires every original native/context artifact")
        filenames = [*descriptor["raw_files"].values(), descriptor["clock_file"], descriptor["receipt_file"]]
        if len(set(filenames)) != len(filenames) or any(name(value) in used for value in filenames):
            raise ValueError("native-v2 source payload paths overlap")
        used.update(filenames)
        files = {original: (root / output).read_bytes() for original, output in descriptor["raw_files"].items()}
        source = read_source(files, (root / descriptor["clock_file"]).read_bytes(),
                             (root / descriptor["receipt_file"]).read_bytes(), profile, manifest["run_start_epoch"])
        sources.append(source)
    if not 1 <= len(sources) <= 16:raise ValueError("bounded native-v2 prepared source inventory required")
    origin, width = finite(manifest["run_start_epoch"]), finite(manifest["window_seconds"])
    if width <= 0:raise ValueError("positive native-v2 window duration required")
    windows, assessments, bindings, context_proof = derive(sources, profile, origin, width)
    if not windows:raise ValueError("native-v2 preparation requires observed windows; the whole episode is empty")
    payloads, captures = {}, []
    for number, source in enumerate(sources):
        grouped = defaultdict(list)
        for fact in source.facts:grouped[fact["sensor_id"]].append(fact)
        clock = load_base("evidence.py").clock_calibration(source.calibration, source.manifest["asset_id"], source.manifest["boot_id"])
        captured_at = source.manifest["native_end_epoch"] + clock["offset_s"]
        if captured_at > source.received:raise ValueError("native-v2 capture completion lies after actual complete acquisition")
        for counter, (sensor, facts) in enumerate(sorted(grouped.items())):
            filename = f"source-{number:03d}-sensor-{counter:02d}.native.jsonl"
            used.add(filename)
            raw = b"".join(canonical(fact) + b"\n" for fact in facts)
            payloads[filename] = raw
            captures.append({"sensor_id": sensor, "asset_id": facts[0]["asset_id"], "source": facts[0]["source"],
                "path": filename, "sha256": sha(raw), "captured_at_epoch": captured_at})
    payloads["collector.json"] = canonical({"schema_version": 1,
        "collector_id": profile["native_outcome_evidence"]["collector_id"], "run_start_epoch": origin, "captures": captures}) + b"\n"
    payloads["windows.jsonl"] = b"".join(canonical(window) + b"\n" for window in windows)
    payloads["context-enrichment.json"] = canonical({"schema_version": 2,
        "kind": "independently_recomputed_native_authorization_context_v2", "identity_bindings": bindings,
        "assessments": {key: value.to_dict() for key, value in sorted(assessments.items())},
        "provenance": context_proof}) + b"\n"
    payloads["native-provenance.json"] = canonical({"schema_version": 2,
        "sources": [{"capture_manifest_sha256": source.manifest_sha, "actual_first_receipt_epoch": source.received,
                      "receipt_sha256": source.receipt_sha, "native_kernel_journal_proof": source.proof}
                     for source in sources]}) + b"\n"
    if used != set(manifest["files_sha256"]):raise ValueError("native-v2 unreserved/missing prepared payload file")
    captures_inventory = [{"manifest_sha256": value} for value in sorted({source.manifest_sha for source in sources})]
    return windows, assessments, context_proof, payloads, captures_inventory


def load_prepared(root, manifest_sha256, *, expected_inventory=None, expected_windows_sha256=None):
    root = io._canonical(root, directory=True)
    manifest = strict_json(io._read(root / "manifest.json", manifest_sha256, 1024*1024))
    fields(manifest, {"schema_version", "kind", "input_index_sha256", "run_start_epoch", "window_seconds", "event_count", "window_count",
        "first_receipt_preserved", "future_identity_enrichment_used", "ground_truth_used", "model_fitted",
        "files_sha256", "sources", "captures", "limits"})
    if (manifest["schema_version"] != 2 or manifest["kind"] != KIND or manifest["first_receipt_preserved"] is not True
            or manifest["future_identity_enrichment_used"] is not False or manifest["ground_truth_used"] is not False
            or manifest["model_fitted"] is not False or not io._digest(manifest["input_index_sha256"])):
        raise ValueError("native-v2 prepared authorization contract mismatch")
    inventory = manifest["files_sha256"]
    if not isinstance(inventory, dict) or not 8 <= len(inventory) <= 256 or {path.name for path in root.iterdir()} != {"manifest.json", *inventory}:
        raise ValueError("native-v2 exact self-contained payload inventory required")
    if expected_inventory is not None and inventory != expected_inventory:raise ValueError("native-v2 independently reserved inventory differs")
    if expected_windows_sha256 is not None and inventory.get("windows.jsonl") != expected_windows_sha256:
        raise ValueError("native-v2 independently reserved windows differ")
    for filename, digest in inventory.items():read(root, filename, digest)
    profile = strict_json((root / "profile.json").read_bytes()); io._no_truth(profile)
    windows, assessments, provenance, derived, captures = reconstruct(root, manifest, profile)
    for filename, raw in derived.items():
        if (root / filename).read_bytes() != raw:raise ValueError("native-v2 prepared context/windows/facts differ from independent replay")
    snapshot = load_native_evidence(root / "collector.json", profile)
    validate_native_windows(windows); admit_native_windows(windows, profile, snapshot)
    if manifest["captures"] != captures or manifest["window_count"] != len(windows) or manifest["event_count"] != len(snapshot.facts):
        raise ValueError("native-v2 prepared source counts/lineage differ")
    admission = verified_context_admission(windows, profile, assessments,
        {"schema_version": 2, "kind": "independent_native_kernel_mtls_registry_first_receipt_replay_v2",
         "captures": captures, "events": provenance})
    return windows, profile, snapshot, manifest, admission


def prepare(index_path, index_sha256, output, *, window_seconds=1., run_start_epoch=None):
    io._check_output(output)
    index = strict_json(io._read(index_path, index_sha256, 1024*1024))
    fields(index, {"schema_version", "kind", "profile", "profile_sha256", "run_start_epoch", "sources"})
    if index["schema_version"] != 2 or index["kind"] != INDEX_KIND:raise ValueError("native-v2 independently pinned preparation index required")
    origin = finite(index["run_start_epoch"] if run_start_epoch is None else run_start_epoch)
    if run_start_epoch is not None and origin != finite(index["run_start_epoch"]):
        raise ValueError("native-v2 common cohort origin must match the independently reserved index")
    width = finite(window_seconds)
    if width <= 0 or not isinstance(index["sources"], list) or not 1 <= len(index["sources"]) <= 16:
        raise ValueError("bounded native-v2 source/window inventory required")
    payloads = {"profile.json": io._read(index["profile"], index["profile_sha256"], 1024*1024)}
    profile = strict_json(payloads["profile.json"]); io._no_truth(profile)
    descriptors = []
    for counter, item in enumerate(index["sources"]):
        fields(item, {"capture", "capture_sha256", "clock", "clock_sha256", "receipt", "receipt_sha256"})
        capture_path = Path(item["capture"])
        capture_raw = io._read(capture_path, item["capture_sha256"], 65536)
        capture = strict_json(capture_raw)
        original_files = {"capture.json": capture_raw}
        for artifact in capture["artifacts"]:
            original = name(artifact["path"])
            if original not in RAW_NAMES or original in original_files:raise ValueError("native-v2 source artifact outside fixed scope")
            original_files[original] = read_pinned(capture_path.parent / original, artifact["sha256"], 32*1024*1024,
                allow_empty=original in {"journal.jsonl", "audit.log"})
        if set(original_files) != RAW_NAMES:raise ValueError("native-v2 source capture inventory incomplete")
        prefix = f"source-{counter:03d}-"
        descriptor = {"raw_files": {}, "clock_file": prefix + "clock.json", "receipt_file": prefix + "receipt.json"}
        for original, raw in original_files.items():
            filename = prefix + original; descriptor["raw_files"][original] = filename; payloads[filename] = raw
        payloads[descriptor["clock_file"]] = io._read(item["clock"], item["clock_sha256"], 65536)
        payloads[descriptor["receipt_file"]] = io._read(item["receipt"], item["receipt_sha256"], 1024*1024)
        descriptors.append(descriptor)
    manifest = {"schema_version": 2, "kind": KIND, "input_index_sha256": index_sha256, "run_start_epoch": origin,
        "window_seconds": width, "event_count": 0, "window_count": 0, "first_receipt_preserved": True,
        "future_identity_enrichment_used": False, "ground_truth_used": False, "model_fitted": False,
        "files_sha256": {name: sha(raw) for name, raw in payloads.items()}, "sources": descriptors, "captures": [],
        "limits": ["Signed authorization is administrative context, never benign intent or a state label.",
                   "Original actor propagation requires the entire independently proved native chain at first complete receipt.",
                   "Transport identity and original actor identity remain separate; no future backfill or timestamp retiming.",
                   "Native collection proves a bounded local read, never completed remote exfiltration."]}
    derived_names = {"collector.json", "windows.jsonl", "context-enrichment.json", "native-provenance.json"}
    # Reserve deterministic output names before reconstruction; raw groups are
    # bounded by the independent capture's endpoint/auth sources.
    for counter, descriptor in enumerate(descriptors):
        data = {original: payloads[name] for original, name in descriptor["raw_files"].items()}
        observed = read_source(data, payloads[descriptor["clock_file"]], payloads[descriptor["receipt_file"]], profile, origin)
        for number in range(len({fact["sensor_id"] for fact in observed.facts})):
            derived_names.add(f"source-{counter:03d}-sensor-{number:02d}.native.jsonl")
    manifest["files_sha256"].update({name: "0" * 64 for name in derived_names})
    with tempfile.TemporaryDirectory(prefix="native-authz-v2-prepare-", dir=Path(output).parent) as directory:
        root = Path(directory).resolve()
        for filename, raw in payloads.items():(root / filename).write_bytes(raw)
        windows, _, _, derived, captures = reconstruct(root, manifest, profile)
        payloads.update(derived)
        if sum(map(len, payloads.values())) > 256*1024*1024:raise ValueError("native-v2 prepared payload exceeds bound")
        manifest.update(files_sha256={name: sha(raw) for name, raw in payloads.items()}, captures=captures,
                        window_count=len(windows), event_count=sum(len(window["events"]) for window in windows))
        for filename, raw in derived.items():(root / filename).write_bytes(raw)
        raw_manifest = canonical(manifest) + b"\n"; (root / "manifest.json").write_bytes(raw_manifest)
        load_prepared(root, sha(raw_manifest), expected_inventory=manifest["files_sha256"])
    destination = io._new_output(output)
    for filename, raw in {**payloads, "manifest.json": raw_manifest}.items():
        with (destination / filename).open("xb") as stream:stream.write(raw)
    return {"status": KIND, "manifest_sha256": sha(raw_manifest), "windows_sha256": manifest["files_sha256"]["windows.jsonl"],
            "payload_artifacts": manifest["files_sha256"], "events": manifest["event_count"], "windows": manifest["window_count"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-index", type=Path, required=True); parser.add_argument("--input-index-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True); parser.add_argument("--window-seconds", type=float, default=1.)
    parser.add_argument("--run-start-epoch", type=float)
    args = parser.parse_args(); print(json.dumps(prepare(args.input_index, args.input_index_sha256, args.output,
        window_seconds=args.window_seconds, run_start_epoch=args.run_start_epoch)))
