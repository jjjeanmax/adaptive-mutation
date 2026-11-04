"""Offline preparation of pinned native facts with actual first raw receipts.

No capture/stimulus, fitting, labels, clock retiming or assertion of intent.
Original fact/receipt/conversion bytes remain unchanged in the private payload.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tempfile

LAB = Path(__file__).resolve().parents[2]
if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import corporate_train as io
from enterprise_context import load_native_evidence, build_windows, admit_native_windows, validate_native_windows

KIND = "measured_native_snapshot_first_receipts_not_continuous_sensor_delivery"
RAW_NAMES = {"raw-capture.json", "journal.jsonl", "audit.log", "enrollment.json"}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}")


def _finite(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:raise ValueError("nonnegative finite measured epoch required")
    return float(value)


def _name(value):
    if not isinstance(value, str) or NAME.fullmatch(value) is None:raise ValueError("fixed sibling payload filename required")
    return value


def _receipt(raw, conversion_raw, provenance_raw, asset, boot):
    receipt, conversion = io.strict_json(raw), io.strict_json(conversion_raw)
    io._fields(receipt, {"schema_version", "asset_id", "raw_manifest_sha256", "reference_before_epoch", "reference_received_epoch",
        "metadata_reference_received_epoch", "qpc_duration_ns", "receipt_kind", "files", "not_controller_response_or_capture_end"}, "raw acquisition receipt")
    if (type(receipt["schema_version"]) is not int or receipt["schema_version"] != 1 or receipt["asset_id"] != asset or
            receipt["receipt_kind"] != "first_complete_operator_raw_acquisition" or
            receipt["not_controller_response_or_capture_end"] is not True):raise ValueError("actual first complete raw acquisition required")
    before, received, metadata = map(_finite, (receipt["reference_before_epoch"], receipt["reference_received_epoch"], receipt["metadata_reference_received_epoch"]))
    if not before <= metadata <= received or type(receipt["qpc_duration_ns"]) is not int or receipt["qpc_duration_ns"] < 0:raise ValueError("invalid measured acquisition interval")
    if not isinstance(receipt["files"], dict) or set(receipt["files"]) != RAW_NAMES:raise ValueError("exact raw acquisition inventory required")
    for value in receipt["files"].values():
        io._fields(value, {"reference_before_epoch", "reference_received_epoch", "qpc_duration_ns", "sha256", "bytes"}, "file acquisition")
        if (not before <= _finite(value["reference_before_epoch"]) <= _finite(value["reference_received_epoch"]) <= received or
                type(value["qpc_duration_ns"]) is not int or value["qpc_duration_ns"] < 0 or
                type(value["bytes"]) is not int or value["bytes"] < 0 or not io._digest(value["sha256"])):raise ValueError("invalid raw file acquisition evidence")
    io._fields(conversion, {"schema_version", "raw_capture_sha256", "raw_clock_calibration", "provenance_sha256", "include_collection", "limitation", "converter_source_sha256"}, "native conversion")
    if (type(conversion["schema_version"]) is not int or conversion["schema_version"] != 1 or
            conversion["raw_capture_sha256"] != receipt["raw_manifest_sha256"] or
            receipt["files"]["raw-capture.json"]["sha256"] != receipt["raw_manifest_sha256"] or
            not io._digest(receipt["raw_manifest_sha256"]) or conversion["provenance_sha256"] != io.sha(provenance_raw) or
            type(conversion["include_collection"]) is not bool):raise ValueError("conversion/raw acquisition binding mismatch")
    code = conversion["converter_source_sha256"]
    if not isinstance(code, dict) or set(code) != {"collector.py", "contract.py", "evidence.py"} or not all(io._digest(value) for value in code.values()):
        raise ValueError("pinned converter source revision required")
    clock = conversion["raw_clock_calibration"]
    if (not isinstance(clock, dict) or clock.get("method") != "reference-bracketed-native-clock" or
            clock.get("asset_id") != asset or clock.get("boot_id") != boot or
            not isinstance(clock.get("samples"), list) or len(clock["samples"]) < 2):raise ValueError("boot-specific measured reference clock required")
    for sample in clock["samples"]:
        if (not isinstance(sample, dict) or not _finite(sample.get("reference_before_epoch")) <=
                _finite(sample.get("reference_after_epoch")) <= received):raise ValueError("future clock enrichment cannot support first receipt")
    provenance = [io.strict_json(line) for line in provenance_raw.splitlines() if line.strip()]
    io._no_truth(provenance);io._no_truth(receipt);io._no_truth(conversion)
    ids = [row["event_id"] for row in provenance if isinstance(row, dict) and "event_id" in row]
    if len(ids) != len(set(ids)):raise ValueError("ambiguous converted provenance event IDs")
    return received, conversion, set(ids), receipt["raw_manifest_sha256"]


def _windows(snapshot, receipts, width):
    events, bindings = [], []
    for fact in snapshot.facts:
        native = {key: value for key, value in fact.items() if key not in {"occurred_s", "evidence_ref"}}
        occurred = native["occurred_epoch"]
        received = receipts[native["event_id"]]
        if occurred > received:raise ValueError("future native occurrence; no receipt clamping or retiming")
        origin = snapshot.run_start_epoch
        issuer = "native-issuer-" + io.sha(json.dumps([native[key] for key in
            ("asset_id", "boot_id", "execution_unit", "process_ref")], separators=(",", ":")).encode())
        bindings.append({"verified": True, "authority": "application", "namespace": "lab02-native-server-session-v1",
            "entity_kind": "server_session", "issuer_sensor_id": issuer, "server_session_id": native["session_id"],
            "selector": {"event_id": native["event_id"], "sensor_id": native["sensor_id"]},
            "valid_from_epoch": occurred, "valid_until_epoch": math.nextafter(occurred, math.inf)})
        events.append({"event_id": native["event_id"], "sensor_id": native["sensor_id"], "asset_id": native["asset_id"],
            "source": native["source"], "operation": native["operation"], "result": native["result"],
            "session_id": native["session_id"], "target": native.get("target_asset_id", native["asset_id"]),
            "occurred_epoch": occurred, "occurred_s": occurred-origin, "received_s": received-origin,
            "run_start_epoch": origin, "native_observation": native, "source_context": {}})
    windows = build_windows(events, window_seconds=width, identity_enrichment={"bindings": bindings})
    validate_native_windows(windows)
    return windows


def _decode_payload(root, manifest):
    profile = io.strict_json((root/"profile.json").read_bytes())
    collector = io.strict_json((root/"collector.json").read_bytes())
    snapshot = load_native_evidence(root/"collector.json", profile)
    sources = manifest["sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 32:raise ValueError("bounded native source inventory required")
    merged, receipts, provenance_ids, raw_captures, expected_files = [], {}, set(), set(), {"profile.json", "collector.json", "windows.jsonl"}
    origins = set()
    for source in sources:
        io._fields(source, {"collector_file", "conversion_file", "receipt_file", "provenance_file", "fact_files"}, "native prepared source")
        for key in ("collector_file", "conversion_file", "receipt_file", "provenance_file"):
            _name(source[key])
            if source[key] in expected_files:raise ValueError("overlapping prepared source filenames")
            expected_files.add(source[key])
        original = io.strict_json((root/source["collector_file"]).read_bytes())
        io._fields(original, {"schema_version", "collector_id", "run_start_epoch", "captures"}, "source collector")
        if type(original["schema_version"]) is not int or original["schema_version"] != 1 or original["collector_id"] != collector["collector_id"]:
            raise ValueError("source collector not enrolled")
        origins.add(_finite(original["run_start_epoch"]))
        if not isinstance(original["captures"], list) or not original["captures"]:raise ValueError("empty native source collector")
        mapping = source["fact_files"]
        if not isinstance(mapping, dict) or set(mapping) != {item["path"] for item in original["captures"]}:raise ValueError("source fact-file mapping mismatch")
        assets = {item["asset_id"] for item in original["captures"]}
        if len(assets) != 1:raise ValueError("each raw acquisition receipt belongs to one producer asset")
        source_facts = []
        for capture in original["captures"]:
            original_name, output_name = _name(capture["path"]), _name(mapping[capture["path"]])
            if output_name in expected_files:raise ValueError("reused native payload file")
            expected_files.add(output_name)
            raw = (root/output_name).read_bytes()
            if io.sha(raw) != capture["sha256"]:raise ValueError("unchanged original native fact bytes required")
            facts = [io.strict_json(line) for line in raw.splitlines() if line.strip()]
            source_facts.extend(facts);merged.append({**capture, "path": output_name})
        boots = {fact["boot_id"] for fact in source_facts}
        if len(boots) != 1:raise ValueError("raw capture cannot mix native boots")
        received, conversion, ids, raw_sha = _receipt((root/source["receipt_file"]).read_bytes(),
            (root/source["conversion_file"]).read_bytes(), (root/source["provenance_file"]).read_bytes(), next(iter(assets)), next(iter(boots)))
        raw_captures.add(raw_sha);provenance_ids.update(ids)
        for capture in original["captures"]:
            if _finite(capture["captured_at_epoch"]) > received:raise ValueError("capture end is after actual first raw acquisition")
        for fact in source_facts:
            if fact["event_id"] in receipts or fact["event_id"] not in ids:raise ValueError("repeated/unbound native provenance event")
            if fact["operation"] == "collection_action" and not conversion["include_collection"]:raise ValueError("collection was not enabled in pinned conversion")
            receipts[fact["event_id"]] = received
    if len(origins) != 1 or next(iter(origins)) != snapshot.run_start_epoch or collector["captures"] != merged:
        raise ValueError("merged collector origin/source descriptors differ")
    if expected_files != set(manifest["files_sha256"]):raise ValueError("unreserved/unused prepared payload files")
    if set(receipts) != set(snapshot.by_event):raise ValueError("prepared native event inventory mismatch")
    windows = _windows(snapshot, receipts, manifest["window_seconds"])
    admission = admit_native_windows(windows, profile, snapshot)
    return windows, profile, snapshot, admission, raw_captures


def load_prepared(root, manifest_sha256, *, expected_inventory=None, expected_windows_sha256=None):
    root = io._canonical(root, directory=True)
    manifest = io.strict_json(io._read(root/"manifest.json", manifest_sha256, 1024*1024))
    io._fields(manifest, {"schema_version", "kind", "input_index_sha256", "run_start_epoch", "window_seconds",
        "event_count", "window_count", "first_receipt_preserved", "future_identity_enrichment_used",
        "ground_truth_used", "model_fitted", "files_sha256", "sources", "captures", "limits"}, "native prepared manifest")
    if (type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1 or manifest["kind"] != KIND or
            manifest["first_receipt_preserved"] is not True or manifest["future_identity_enrichment_used"] is not False or
            manifest["ground_truth_used"] is not False or manifest["model_fitted"] is not False or not io._digest(manifest["input_index_sha256"])):
        raise ValueError("unsupported native prepared observation contract")
    _finite(manifest["run_start_epoch"])
    if _finite(manifest["window_seconds"]) <= 0:raise ValueError("positive window duration required")
    inventory = manifest["files_sha256"]
    if not isinstance(inventory, dict) or not 4 <= len(inventory) <= 256:raise ValueError("bounded native payload inventory required")
    if expected_inventory is not None and inventory != expected_inventory:raise ValueError("native payload differs from independently reserved cohort inventory")
    if expected_windows_sha256 is not None and inventory.get("windows.jsonl") != expected_windows_sha256:raise ValueError("native windows checksum reservation mismatch")
    if {path.name for path in root.iterdir()} != {"manifest.json", *inventory}:raise ValueError("unreserved native payload extras")
    for name, digest in inventory.items():io._read(root/_name(name), digest, 32*1024*1024)
    windows, profile, snapshot, admission, raw_captures = _decode_payload(root, manifest)
    actual = [io.strict_json(line) for line in (root/"windows.jsonl").read_bytes().splitlines() if line.strip()]
    if actual != windows:raise ValueError("prepared windows differ from admitted native facts/first receipts/bindings")
    validate_native_windows(actual);admit_native_windows(actual, profile, snapshot)
    if (manifest["run_start_epoch"] != snapshot.run_start_epoch or manifest["window_count"] != len(actual) or
            manifest["event_count"] != len(snapshot.facts) or
            manifest["captures"] != [{"manifest_sha256": value} for value in sorted(raw_captures)]):raise ValueError("native prepared counts/capture lineage mismatch")
    return actual, profile, snapshot, manifest


def prepare(index_path, index_sha256, output, *, window_seconds=1.):
    io._check_output(output)
    index = io.strict_json(io._read(index_path, index_sha256, 1024*1024))
    io._fields(index, {"schema_version", "kind", "profile", "profile_sha256", "collectors"}, "native preparation index")
    if type(index["schema_version"]) is not int or index["schema_version"] != 1 or index["kind"] != "independently_pinned_native_preparation_inputs":raise ValueError("independently pinned native preparation index required")
    width = _finite(window_seconds)
    if width <= 0:raise ValueError("positive window duration required")
    profile_raw = io._read(index["profile"], index["profile_sha256"], 1024*1024)
    profile = io.strict_json(profile_raw);io._no_truth(profile)
    if not isinstance(index["collectors"], list) or not 1 <= len(index["collectors"]) <= 16:raise ValueError("bounded native collectors required")
    payloads = {"profile.json": profile_raw};sources, merged, origins = [], [], set()
    for number, item in enumerate(index["collectors"]):
        io._fields(item, {"collector", "collector_sha256", "conversion", "conversion_sha256", "receipt", "receipt_sha256"}, "native preparation source")
        collector_raw = io._read(item["collector"], item["collector_sha256"], 65536)
        conversion_raw = io._read(item["conversion"], item["conversion_sha256"], 1024*1024)
        receipt_raw = io._read(item["receipt"], item["receipt_sha256"], 1024*1024)
        original = io.strict_json(collector_raw);conversion = io.strict_json(conversion_raw)
        snapshot = load_native_evidence(item["collector"], profile)
        origins.add(snapshot.run_start_epoch)
        prefix = "source-"+str(number).zfill(3)
        source = {"collector_file": prefix+"-collector.json", "conversion_file": prefix+"-conversion.json",
                  "receipt_file": prefix+"-receipt.json", "provenance_file": prefix+"-provenance.jsonl", "fact_files": {}}
        payloads.update({source["collector_file"]: collector_raw, source["conversion_file"]: conversion_raw, source["receipt_file"]: receipt_raw})
        payloads[source["provenance_file"]] = io._read(Path(item["conversion"]).parent/"provenance.jsonl", conversion["provenance_sha256"], 32*1024*1024)
        for capture in original["captures"]:
            name = _name(capture["path"])
            raw = io._read(Path(item["collector"]).parent/name, capture["sha256"], 16*1024*1024)
            output_name = prefix+"-"+str(len(source["fact_files"])).zfill(2)+".native.jsonl"
            payloads[output_name] = raw;source["fact_files"][name] = output_name;merged.append({**capture, "path": output_name})
        sources.append(source)
    if len(origins) != 1:raise ValueError("native sources require one actual common reference origin; no retiming")
    origin = next(iter(origins))
    payloads["collector.json"] = (json.dumps({"schema_version": 1, "collector_id": profile["native_outcome_evidence"]["collector_id"],
        "run_start_epoch": origin, "captures": merged}, indent=2)+"\n").encode()
    if sum(len(raw) for raw in payloads.values()) > 256*1024*1024:raise ValueError("native prepared payload exceeds bound")
    manifest = {"schema_version": 1, "kind": KIND, "input_index_sha256": index_sha256,
        "run_start_epoch": origin, "window_seconds": width, "event_count": 0, "window_count": 0,
        "first_receipt_preserved": True, "future_identity_enrichment_used": False, "ground_truth_used": False, "model_fitted": False,
        "files_sha256": {}, "sources": sources, "captures": [],
        "limits": ["Receipt is first complete operator raw acquisition, not continuous sensor arrival or detection latency.",
                   "Native occurrence epochs and copied fact bytes are unchanged; no clock retiming/clamping.",
                   "Session correlation derives from admitted asset/boot/unit/process/session, not principal identity or authorization.",
                   "Pinned source integrity relies on independent collector/operator trust; no malicious intent or accuracy is established."]}
    # Admission occurs in an isolated private sibling stage BEFORE the requested
    # output exists. Inputs remain untouched; no failed admission emits a manifest.
    with tempfile.TemporaryDirectory(prefix="lab02-native-prepare-", dir=Path(output).parent) as temporary:
        stage = Path(temporary).resolve()
        if stage.parent != Path(output).parent.resolve():raise ValueError("unexpected preparation stage")
        for name, raw in payloads.items():(stage/name).write_bytes(raw)
        manifest["files_sha256"] = {name: io.sha(raw) for name, raw in payloads.items()}
        # Decoder reserves windows.jsonl even before the deterministic projection.
        manifest["files_sha256"]["windows.jsonl"] = "0"*64
        windows, _, snapshot, _, raw_captures = _decode_payload(stage, manifest)
        payloads["windows.jsonl"] = b"".join((json.dumps(row, separators=(",", ":"), allow_nan=False)+"\n").encode() for row in windows)
        manifest.update(event_count=len(snapshot.facts), window_count=len(windows),
            captures=[{"manifest_sha256": value} for value in sorted(raw_captures)],
            files_sha256={name: io.sha(raw) for name, raw in payloads.items()})
        (stage/"windows.jsonl").write_bytes(payloads["windows.jsonl"])
        manifest_raw = (json.dumps(manifest, indent=2, allow_nan=False)+"\n").encode()
        (stage/"manifest.json").write_bytes(manifest_raw)
        load_prepared(stage, io.sha(manifest_raw), expected_inventory=manifest["files_sha256"])
    out = io._new_output(output)
    for name, raw in {**payloads, "manifest.json": manifest_raw}.items():
        with (out/name).open("xb") as handle:handle.write(raw)
    return {"status": KIND, "manifest_sha256": io.sha(manifest_raw), "windows_sha256": manifest["files_sha256"]["windows.jsonl"],
            "payload_artifacts": manifest["files_sha256"], "events": manifest["event_count"], "windows": manifest["window_count"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-index", type=Path, required=True);parser.add_argument("--input-index-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True);parser.add_argument("--window-seconds", type=float, default=1.)
    args = parser.parse_args();print(json.dumps(prepare(args.input_index, args.input_index_sha256, args.output, window_seconds=args.window_seconds)))


if __name__ == "__main__":main()
