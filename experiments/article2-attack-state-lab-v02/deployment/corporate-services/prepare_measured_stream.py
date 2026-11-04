"""Prepare first-seen observations from an explicitly ordered polling series.

Every capture remains independently verified. Baseline rows are excluded by
stable ID, never by an operator truth label. Original occurrence times and the
first measured receipt are retained; no later binding enriches an older event.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import prepare_measured_windows as batch


def assemble(captures, *, window_seconds=1.0, trusted_proxy=batch.PROXY):
    if not isinstance(captures, list) or not 2 <= len(captures) <= 128:
        raise ValueError("Expected baseline plus 1..127 ordered measured captures")
    width = batch.finite(window_seconds)
    if width <= 0 or trusted_proxy != batch.PROXY:
        raise ValueError("Positive window width and enrolled proxy required")
    producer = pins = origin = previous_receipt = None
    previous_rows = {}; seen = {}; windows = []; events = []; custody = []
    keys = set(); total = 0; baseline_count = 0
    for index, specification in enumerate(captures):
        if not isinstance(specification, dict) or set(specification) != {"directory", "manifest_sha256"}:
            raise ValueError("Capture specification requires directory and manifest_sha256 only")
        manifest, receipt, rows, hashes = batch.load_capture(Path(specification["directory"]), specification["manifest_sha256"])
        total += sum(entry.get("bytes", 0) for entry in manifest["files"].values())
        if total > 256 * 1024 * 1024:
            raise ValueError("Polling series exceeds bounded input volume")
        if producer is None:
            producer, pins = manifest["producer"], manifest["transport"]["host_key_fingerprints"]
        elif producer != manifest["producer"] or pins != manifest["transport"]["host_key_fingerprints"]:
            raise ValueError("Producer process, boot or SSH custody changed within series")
        received_epoch = receipt["used_target_epoch"]
        if previous_receipt is not None and received_epoch <= previous_receipt:
            raise ValueError("Capture receipts must increase without clock retiming")
        previous_receipt = received_epoch
        for name, prior in previous_rows.items():
            if rows[name][:len(prior)] != prior:
                raise ValueError("Journal shrank, rotated or changed an already observed prefix")
        current = batch.observed_events(rows)
        if origin is None:
            # This source-derived origin is fixed by the baseline; no GT boundary.
            origin = min((batch.finite(e["occurred_epoch"]) for e in current), default=receipt["point_target_epoch"])
        fresh = []
        for event in current:
            identifier = event["event_id"]
            body = json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False)
            if identifier in seen:
                if seen[identifier] != body:
                    raise ValueError("Conflicting stable event ID")
                continue
            seen[identifier] = body
            if index == 0:
                baseline_count += 1
                continue
            occurred = batch.finite(event["occurred_epoch"]) - origin
            received = received_epoch - origin
            if occurred < 0 or received < occurred:
                raise ValueError("Impossible measured occurrence/receipt ordering")
            event.update(occurred_s=occurred, received_s=received, run_start_epoch=origin)
            fresh.append(event)
        # Use ONLY the binding prefix available at this event's first receipt.
        current_windows = batch.build_windows(fresh, window_seconds=width,
            identity_enrichment={"bindings": rows["api-bindings.jsonl"]}, trusted_proxies=(trusted_proxy,))
        for window in current_windows:
            key = (window["family_id"], window["window_index"])
            if key in keys:
                raise ValueError("Two polling batches collide in one entity/window; use shorter windows")
            keys.add(key)
        windows.extend(current_windows); events.extend(fresh)
        custody.append({"manifest_sha256": specification["manifest_sha256"],
            "raw_files_sha256": hashes, "receipt": receipt, "new_events": len(fresh),
            "new_windows": len(current_windows), "baseline": index == 0})
        previous_rows = rows
    if not events:
        raise ValueError("No new measured observations after the baseline")
    windows.sort(key=lambda w: (w["family_id"], w["window_index"]))
    events.sort(key=lambda e: (e["received_s"], e["event_id"]))
    return events, windows, {"schema_version": 1,
        "kind": "measured_polling_first_receipts_not_continuous_sensor_delivery",
        "producer": producer, "run_start_epoch": origin,
        "window_seconds": width, "trusted_proxy": trusted_proxy,
        "baseline_events_excluded": baseline_count, "event_count": len(events),
        "window_count": len(windows), "captures": custody,
        "first_receipt_preserved": True, "future_identity_enrichment_used": False,
        "ground_truth_used": False, "model_fitted": False,
        "limits": ["Polling receipt includes the measured polling/transport delay; no exact sensor arrival claim.",
            "Sequential journals are not an atomic snapshot; unresolved bindings remain unresolved.",
            "Producer restarts, journal rotation, source changes and clock-order conflicts stop this series.",
            "P3 history requires the full allowed prefix; this adapter stores no cross-CLI model state."]}


def prepare(captures, output, *, window_seconds=1.0, trusted_proxy=batch.PROXY):
    events, windows, manifest = assemble(captures, window_seconds=window_seconds, trusted_proxy=trusted_proxy)
    output = Path(output)
    if not output.is_absolute() or output.exists() or batch.canonical(output.parent, directory=True) != output.parent:
        raise ValueError("Output must be a new directory below a canonical existing parent")
    batch.outside_git(output.parent)
    payloads = {"events.jsonl": b"".join((json.dumps(e, separators=(",", ":"), allow_nan=False)+"\n").encode() for e in events),
        "windows.jsonl": b"".join((json.dumps(w, separators=(",", ":"), allow_nan=False)+"\n").encode() for w in windows)}
    manifest.update(adapter_source_sha256=batch.digest(Path(__file__).read_bytes()),
        batch_adapter_source_sha256=batch.digest(Path(batch.__file__).read_bytes()),
        files_sha256={name: batch.digest(raw) for name, raw in payloads.items()})
    payloads["manifest.json"] = (json.dumps(manifest, indent=2, allow_nan=False)+"\n").encode()
    output.mkdir(mode=0o700)
    for name, raw in payloads.items():
        with (output/name).open("xb") as stream:
            os.chmod(stream.name, 0o600)
            stream.write(raw)
    return {"status": manifest["kind"], "events": len(events), "windows": len(windows),
            "manifest_sha256": batch.digest(payloads["manifest.json"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-index", type=Path, required=True, help="JSON list: baseline first, then ordered capture directory+manifest_sha256")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--window-seconds", type=float, default=1)
    args = parser.parse_args()
    captures = batch.capture.strict_json(batch.read_file(args.capture_index, 262144))
    print(json.dumps(prepare(captures, args.output, window_seconds=args.window_seconds)))


if __name__ == "__main__":
    main()
