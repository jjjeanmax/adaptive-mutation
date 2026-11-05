"""Pinned, bounded streaming adapter for LANL cyber1 historical events.

This prepares source records and a separate partial-annotation join diagnostic.
It never fits/evaluates the Lab02 estimator, assigns q0-q5, or treats unmarked
activity as benign. Source clocks remain publisher-relative whole seconds;
neither first delivery time nor live detection latency is available.

Official schemas: https://csr.lanl.gov/data/cyber1/
No downloader, registration, email submission or implicit input discovery.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import csv
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat


DESCRIPTION_URL = "https://csr.lanl.gov/data/cyber1/"
SCHEMA = "external_lanl_cyber1_record_v1"
FIELDS = {
    "auth": ("time_s", "source_user", "destination_user", "source_computer", "destination_computer",
             "authentication_type", "logon_type", "authentication_orientation", "outcome"),
    "proc": ("time_s", "user", "computer", "process_name", "process_action"),
    "dns": ("time_s", "source_computer", "resolved_computer"),
    "flows": ("time_s", "duration_s", "source_computer", "source_port", "destination_computer",
              "destination_port", "protocol", "packet_count", "byte_count"),
    "redteam": ("time_s", "user", "source_computer", "destination_computer"),
}
NUMERIC = {"time_s", "duration_s", "protocol", "packet_count", "byte_count"}
DEFAULT_MAX_INPUT_BYTES = 16 * 1024**3
DEFAULT_MAX_DECOMPRESSED_BYTES = 1024**3
DEFAULT_MAX_LINES = 1_000_000
DEFAULT_MAX_LINE_BYTES = 8192
DEFAULT_MAX_ERRORS = 100
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024**3
MAX_REDTEAM_KEYS = 100_000
MAX_ANNOTATIONS_PER_KEY = 64


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _integer(value):
    return type(value) is int and value > 0


def _path(value, *, directory=False):
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical absolute source/output-parent path required")
    for item in (path, *path.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("symlink/reparse paths refused")
        if (item/".git").exists() or (item/".git").is_file():
            raise ValueError("external source data and outputs must remain outside Git")
    info = path.stat()
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("existing directory required")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("single-link regular source file required")
    return path


def _new_output(value):
    path = Path(value)
    if not path.is_absolute() or path.exists() or path.is_symlink():
        raise ValueError("new absolute output directory required")
    _path(path.parent, directory=True)
    return path


def _file_state(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _pinned_open(stack, descriptor, maximum):
    if not isinstance(descriptor, dict) or set(descriptor) != {"path", "sha256"} or not _digest(descriptor["sha256"]):
        raise ValueError("explicit source path and SHA256 descriptor required")
    path = _path(descriptor["path"])
    stream = stack.enter_context(path.open("rb"))
    before = os.fstat(stream.fileno())
    if not 0 < before.st_size <= maximum:
        raise ValueError("source file size exceeds declared bound")
    digest = hashlib.sha256()
    read = 0
    while chunk := stream.read(1024 * 1024):
        read += len(chunk)
        if read > maximum:
            raise ValueError("source file grew beyond declared bound")
        digest.update(chunk)
    if digest.hexdigest() != descriptor["sha256"] or _file_state(os.fstat(stream.fileno())) != _file_state(before):
        raise ValueError("source checksum or file descriptor changed")
    stream.seek(0)
    return path, stream, _file_state(before)


def parse_record(kind, line, *, file_sha256, line_number):
    """Parse one original physical line; '?' is unknown, never a normal label."""
    if kind not in FIELDS or not _digest(file_sha256) or not _integer(line_number):
        raise ValueError("known source kind, pinned file and positive physical line required")
    if not isinstance(line, str) or not line or any(c in line for c in ("\0", "\r", "\n")):
        raise ValueError("one nonempty decoded physical record required")
    try:
        values = next(csv.reader([line], strict=True))
    except csv.Error:
        raise ValueError("invalid CSV record") from None
    if len(values) != len(FIELDS[kind]):
        raise ValueError("source field count differs from publisher schema")
    fields, unknown = {}, []
    for name, value in zip(FIELDS[kind], values):
        if not value or len(value) > 512 or any(ord(c) < 32 for c in value):
            raise ValueError("empty, oversized or control-character field")
        if value == "?":
            fields[name] = None
            unknown.append(name)
        elif name in NUMERIC:
            if re.fullmatch(r"[0-9]{1,19}", value) is None or int(value) > 2**63-1 or (name == "time_s" and int(value) < 1):
                raise ValueError("publisher numeric field must be bounded whole seconds/count")
            fields[name] = int(value)
        else:
            # Ports can be numeric or anonymized labels (e.g. N10471). User,
            # computer and process strings are opaque cross-source identifiers.
            fields[name] = value
    identity = f"lanl-cyber1-v1\0{kind}\0{file_sha256}\0{line_number}".encode("ascii")
    record = {"schema": SCHEMA, "source_kind": kind,
              "record_id": "lanl-cyber1:" + kind + ":" + _sha(identity),
              "origin": {"file_sha256": file_sha256, "physical_line": line_number},
              "clock": {"domain": "publisher_relative_seconds", "epoch_disclosed": False,
                        "resolution_s": 1, "first_received_time": None},
              "fields": fields, "unknown_fields": unknown}
    if kind == "redteam":
        record["publisher_annotation"] = "known_redteam_authentication_compromise_event"
    else:
        record["annotation_status"] = "not_fully_labeled"
    return record


def _line_json(stream, value, budget):
    line = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    # ensure_ascii is intentionally the JSON default, so each output character
    # is one UTF-8 byte and the shared disk budget is exact.
    if len(line) > budget[0]:
        raise ValueError("normalized output byte budget exceeded")
    budget[0] -= len(line)
    stream.write(line)


def _file_sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _record_key(record, user_field):
    fields = record["fields"]
    values = tuple(fields.get(name) for name in ("time_s", user_field, "source_computer", "destination_computer"))
    return values if all(value is not None for value in values) else None


def prepare(sources, output, *, max_lines_per_source=DEFAULT_MAX_LINES,
            max_line_bytes=DEFAULT_MAX_LINE_BYTES,
            max_decompressed_bytes_per_source=DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_input_bytes_per_source=DEFAULT_MAX_INPUT_BYTES,
            max_errors=DEFAULT_MAX_ERRORS, max_output_bytes=DEFAULT_MAX_OUTPUT_BYTES, error_policy="refuse"):
    """Prepare local pinned sources with bounded memory and explicit scan scope.

    auth and redteam are required. Optional proc/dns/flows retain their original
    schemas. Every full original file is SHA-verified before output creation;
    preparation may scan only a bounded prefix, explicitly marked incomplete.
    Files stay open across verification and parsing; descriptor changes refuse.
    """
    if (not isinstance(sources, dict) or not {"auth", "redteam"} <= set(sources)
            or not set(sources) <= set(FIELDS)):
        raise ValueError("pinned auth and redteam sources, plus known optional sources required")
    bounds = {"max_lines_per_source": max_lines_per_source, "max_line_bytes": max_line_bytes,
              "max_decompressed_bytes_per_source": max_decompressed_bytes_per_source,
              "max_input_bytes_per_source": max_input_bytes_per_source, "max_errors": max_errors,
              "max_output_bytes": max_output_bytes}
    if not all(_integer(value) for value in bounds.values()) or error_policy not in {"refuse", "record"}:
        raise ValueError("positive finite resource bounds and explicit error policy required")
    output = _new_output(output)
    report = {"schema_version": 1, "kind": "pinned_external_lanl_cyber1_preparation",
              "status": "in_progress", "publisher_description": DESCRIPTION_URL,
              "bounds": bounds, "error_policy": error_policy, "sources": {},
              "state_labels_created": False, "unmarked_events_assumed_benign": False,
              "model_evaluated": False, "live_latency_measured": False,
              "scope": "Historical source/correlation preparation with partial publisher-positive annotations; no complete q0-q5 ground truth.",
              "annotation_link_semantics": "Exact relative-time/host/user-key candidates. Source and destination user matches are reported separately because the publisher's four-column annotation does not name the authentication user-field role."}
    with ExitStack() as stack:
        opened = {kind: _pinned_open(stack, descriptor, max_input_bytes_per_source)
                  for kind, descriptor in sources.items()}
        if len({str(item[0]) for item in opened.values()}) != len(opened):
            raise ValueError("one distinct original file per declared source required")
        output.mkdir(mode=0o700)
        annotations = {}
        annotation_ids, linked_ids = set(), set()
        output_budget = [max_output_bytes]
        try:
            diagnostics = stack.enter_context((output/"schema-errors.jsonl").open("x", encoding="utf-8", newline="\n"))
            links = stack.enter_context((output/"redteam-auth-links.jsonl").open("x", encoding="utf-8", newline="\n"))
            link_count = 0
            # Publisher annotations are held in a bounded index, not copied into
            # observation features or converted into six-state labels.
            for kind in ["redteam", "auth", *[name for name in ("proc", "dns", "flows") if name in sources]]:
                path, raw, original_state = opened[kind]
                stats = {"path": str(path), "sha256": sources[kind]["sha256"], "file_bytes": original_state[2],
                         "compression": "gzip" if path.suffix.lower() == ".gz" else "plain",
                         "physical_lines_scanned": 0, "valid_records": 0, "invalid_records": 0,
                         "records_with_unknown_fields": 0, "unknown_field_values": 0,
                         "decompressed_bytes_scanned": 0, "scan_complete": False,
                         "stop_reason": None, "first_known_time_s": None, "last_known_time_s": None,
                         "time_order_decreases": 0, "original_descriptor_unchanged": False}
                report["sources"][kind] = stats
                reader = stack.enter_context(gzip.GzipFile(fileobj=raw, mode="rb")) if stats["compression"] == "gzip" else raw
                destination = stack.enter_context((output/(kind+".jsonl")).open("x", encoding="utf-8", newline="\n"))
                previous_time = None
                while stats["physical_lines_scanned"] < max_lines_per_source:
                    data = reader.readline(max_line_bytes+1)
                    if not data:
                        stats.update(scan_complete=True, stop_reason="eof")
                        break
                    stats["physical_lines_scanned"] += 1
                    stats["decompressed_bytes_scanned"] += len(data)
                    if len(data) > max_line_bytes or stats["decompressed_bytes_scanned"] > max_decompressed_bytes_per_source:
                        raise ValueError("decompressed line/byte bound exceeded")
                    try:
                        text = data.decode("utf-8").removesuffix("\n").removesuffix("\r")
                        record = parse_record(kind, text, file_sha256=stats["sha256"], line_number=stats["physical_lines_scanned"])
                    except (UnicodeDecodeError, ValueError):
                        stats["invalid_records"] += 1
                        _line_json(diagnostics, {"source_kind": kind, "file_sha256": stats["sha256"],
                            "physical_line": stats["physical_lines_scanned"], "raw_line_sha256": _sha(data),
                            "reason": "invalid_publisher_record_preserved_as_diagnostic_not_normal_state"}, output_budget)
                        if error_policy == "refuse" or sum(value["invalid_records"] for value in report["sources"].values()) > max_errors:
                            raise ValueError("publisher schema error; original partial outputs preserved") from None
                        continue
                    stats["valid_records"] += 1
                    missing = len(record["unknown_fields"])
                    stats["records_with_unknown_fields"] += int(missing > 0)
                    stats["unknown_field_values"] += missing
                    time = record["fields"]["time_s"]
                    if time is not None:
                        if stats["first_known_time_s"] is None:
                            stats["first_known_time_s"] = time
                        stats["last_known_time_s"] = time
                        stats["time_order_decreases"] += int(previous_time is not None and time < previous_time)
                        previous_time = time
                    _line_json(destination, record, output_budget)
                    if kind == "redteam":
                        annotation_ids.add(record["record_id"])
                        if len(annotation_ids) > MAX_REDTEAM_KEYS:
                            raise ValueError("publisher annotation index exceeds bounded memory")
                        key = _record_key(record, "user")
                        if key is not None:
                            bucket = annotations.setdefault(key, [])
                            bucket.append(record["record_id"])
                            if len(bucket) > MAX_ANNOTATIONS_PER_KEY:
                                raise ValueError("publisher annotation key fanout exceeds bound")
                    elif kind == "auth":
                        matches = {}
                        for user_field in ("source_user", "destination_user"):
                            key = _record_key(record, user_field)
                            for annotation_id in annotations.get(key, ()):
                                matches.setdefault(annotation_id, []).append(user_field)
                        for annotation_id, fields in matches.items():
                            linked_ids.add(annotation_id)
                            link_count += 1
                            _line_json(links, {"kind": "publisher_partial_annotation_key_match",
                                "authentication_record_id": record["record_id"],
                                "publisher_annotation_record_id": annotation_id,
                                "matched_authentication_user_fields": fields,
                                "state_label_assigned": False}, output_budget)
                if stats["stop_reason"] is None:
                    stats["stop_reason"] = "max_lines_prefix_limit"
                if _file_state(os.fstat(raw.fileno())) != original_state:
                    raise ValueError("original source descriptor changed during preparation")
                stats["original_descriptor_unchanged"] = True
                destination.flush()
            report["partial_annotation_diagnostic"] = {
                "publisher_annotation_records_scanned": len(annotation_ids),
                "publisher_annotations_with_auth_key_candidates": len(linked_ids),
                "publisher_annotations_without_scanned_auth_key_candidates": len(annotation_ids-linked_ids),
                "candidate_link_records": link_count,
                "interpretation": "Join coverage of the scanned source prefixes only; not classifier recall, precision, FPR or complete benign truth."}
            report["status"] = "prepared_historical_sources_with_explicit_partial_annotation_scope"
            report["normalized_output_bytes"] = max_output_bytes-output_budget[0]
        except Exception as error:
            report.update(status="refused_partial_outputs_preserved", error_class=type(error).__name__,
                          reason="source_schema_resource_or_descriptor_validation_failed")
            (output/"failure.json").write_text(json.dumps(report, sort_keys=True, indent=2, allow_nan=False)+"\n", encoding="utf-8")
            raise
        # Close/flush every output stream before hashing the immutable inventory.
        for stream in (diagnostics, links):
            stream.flush()
    expected_names = {kind+".jsonl" for kind in sources} | {"schema-errors.jsonl", "redteam-auth-links.jsonl"}
    if {path.name for path in output.iterdir()} != expected_names:
        raise ValueError("unexpected file in new external preparation directory")
    report["files_sha256"] = {name: _file_sha(output/name) for name in sorted(expected_names)}
    raw_manifest = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False)+"\n").encode("utf-8")
    with (output/"manifest.json").open("xb") as stream:
        stream.write(raw_manifest)
    return {"status": report["status"], "manifest_sha256": _sha(raw_manifest), "output": str(output)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for kind in FIELDS:
        parser.add_argument("--"+kind, type=Path, required=kind in {"auth", "redteam"})
        parser.add_argument("--"+kind+"-sha256", required=kind in {"auth", "redteam"})
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-lines-per-source", type=int, default=DEFAULT_MAX_LINES)
    parser.add_argument("--max-line-bytes", type=int, default=DEFAULT_MAX_LINE_BYTES)
    parser.add_argument("--max-decompressed-bytes-per-source", type=int, default=DEFAULT_MAX_DECOMPRESSED_BYTES)
    parser.add_argument("--max-input-bytes-per-source", type=int, default=DEFAULT_MAX_INPUT_BYTES)
    parser.add_argument("--max-errors", type=int, default=DEFAULT_MAX_ERRORS)
    parser.add_argument("--max-output-bytes", type=int, default=DEFAULT_MAX_OUTPUT_BYTES)
    parser.add_argument("--error-policy", choices=("refuse", "record"), default="refuse")
    args = parser.parse_args()
    sources = {}
    for kind in FIELDS:
        path, pin = getattr(args, kind), getattr(args, kind+"_sha256")
        if (path is None) != (pin is None):
            parser.error("each optional source needs both path and SHA256")
        if path is not None:
            sources[kind] = {"path": str(path), "sha256": pin}
    result = prepare(sources, args.output, max_lines_per_source=args.max_lines_per_source,
        max_line_bytes=args.max_line_bytes, max_decompressed_bytes_per_source=args.max_decompressed_bytes_per_source,
        max_input_bytes_per_source=args.max_input_bytes_per_source, max_errors=args.max_errors,
        max_output_bytes=args.max_output_bytes, error_policy=args.error_policy)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
