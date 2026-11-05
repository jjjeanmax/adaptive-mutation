"""Protected continuous native observations -> existing five-value admission.

prepare(index, independently_pinned_sha, NEW_output) and load_prepared(...) are
the actual dataset ingress. Source frames keep their original first receipt;
a canonical fact becomes available only when its Journal, kernel, public
context and clock proof bytes have all arrived. No legacy capture is invented.
This is historical causal-prefix reconstruction, not a claim that native proof
computation already ran at its raw receipt time. No model, labels or traffic.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile

LAB = Path(__file__).resolve().parent
for directory in (LAB / "deployment/continuous-native-r08b", LAB / "deployment/continuous-monitor-r08"):
    if str(directory) not in sys.path:sys.path.insert(0, str(directory))
import cmr08_admission as monitor_admission
import cmr08_collector as monitor_collector
import cmr08_contract as monitor
from continuous_native_evidence import (PUBLIC_NAMES, LIMITATIONS, closed, finite, journal_row,
                                         prefix_source, read_publication, require, context, v2)
import corporate_train as protected
from public_entity_r08b import get_public_entity_binding, native_binding
from authorization_evidence import verified_context_admission
from enterprise_context import admit_native_windows, build_windows, load_native_evidence, validate_native_windows

KIND = "measured_continuous_native_authorization_r08b"
HTTP_KIND = "measured_http_prefix_proof_complete_authorization_r08b"
INCREMENTAL_HTTP_KIND = "measured_incremental_http_authorization_r08b"
PROTOCOL_SHA256 = "b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c"
PROFILE_FIELD = "continuous_native_admission_r08b"
INDEX_KIND = "independently_pinned_continuous_native_inputs_r08b"
MAX_PAYLOAD = 256 * 1024 * 1024
MAX_SOURCE = 32 * 1024 * 1024
MAX_FRAMES = 300
MAX_ROWS = 4096
DERIVED = {"windows.jsonl", "collector.json", "context-enrichment.json", "native-provenance.json"}


def encoded(value):return v2.canonical(value) + b"\n"


def descriptor(value):
    closed(value, {"path", "sha256"})
    require(protected._digest(value["sha256"]), "explicit independently reserved artifact pin required")
    return value


def filename(value):
    require(isinstance(value, str) and 0 < len(value) <= 159 and Path(value).name == value and
            all(c.isascii() and (c.isalnum() or c in "-_.") for c in value), "fixed sibling payload name required")
    return value


def read_file(path, pin, limit=MAX_SOURCE):
    require(protected._digest(pin), "explicit input pin required")
    path = protected._canonical(path)
    require(path.stat().st_size <= limit, "bounded continuous-native artifact required")
    with path.open("rb") as stream:raw = stream.read(limit+1)
    require(len(raw) <= limit and v2.sha(raw) == pin, "bounded pinned continuous-native bytes mismatch")
    return raw


def clock_id(profile):
    value = profile.get(PROFILE_FIELD)
    closed(value, {"schema_version", "protocol_sha256", "reference_clock_id"})
    require(value["schema_version"] == 1 and value["protocol_sha256"] == PROTOCOL_SHA256
            and isinstance(value["reference_clock_id"], str) and
            0 < len(value["reference_clock_id"]) <= 256, "protected public reference clock identity required")
    if "enterprise_runtime_r08b" in profile:
        runtime = profile["enterprise_runtime_r08b"];closed(runtime,{"schema_version","reference_clock_id"})
        require(runtime["schema_version"] == 1 and runtime["reference_clock_id"] == value["reference_clock_id"],
                "public source/runtime reference clocks differ")
    return value["reference_clock_id"]


def _admit_stream(files, pins, temporary):
    closed(pins, {"sha256", "enrollment_sha256", "public_key_sha256", "collector_source_sha256"})
    require(all(protected._digest(pin) for pin in pins.values()), "explicit independent raw monitor pins required")
    require(set(files) == monitor_collector.FILES | {"capture.json"}, "original exact continuous-monitor inventory required")
    temporary.mkdir()
    for name, raw in files.items():(temporary / name).write_bytes(raw)
    return monitor_admission.admit_capture(temporary.resolve(), pins["sha256"],
        enrollment_sha256=pins["enrollment_sha256"], public_key_sha256=pins["public_key_sha256"],
        collector_source_sha256=pins["collector_source_sha256"], openssl=_openssl())


def _openssl():
    import authz_context
    return authz_context._openssl(None)


def _project_source(stream, publication, monitor_enrollment, manifest_sha, origin):
    evidence = stream.evidence;frames = evidence["frames"]
    require(0 < len(frames) <= MAX_FRAMES, "bounded nonempty continuous native frame inventory required")
    require(evidence["failure"] is None and not evidence["unprocessed_received_suffix_bytes"],
            "refused continuous native suffix remains raw, not feature evidence")
    require(all(not set(event["reasons"])-LIMITATIONS for event in evidence["events"]),
            "continuous terminal/source clock discontinuity remains raw, not feature evidence")
    require(v2.UNIT in monitor_enrollment["journal_units"] and 62020 in monitor_enrollment["audit_custody"]["attacked_uids"],
            "native V2 journal/UID is not enrolled in the raw monitor")
    asset = publication.manifest["asset_id"];boot = publication.manifest["boot_id"].replace("-", "")
    require(monitor_enrollment["asset_id"] == asset and all(f["body"]["identity"]["boot_id"].replace("-", "") == boot
            for f in frames), "native publication/monitor source boot or asset mismatch")
    offsets = frames[0]["body"]["audit"]["position_before"]
    inode = (offsets["device"], offsets["inode"]);start_offset = offsets["offset"]
    raw = bytearray();rows = [];raw_receipts = {};states = [];first = {};excluded = 0
    frozen_facts, frozen_proofs, frozen_associations = {}, {}, {}
    resolved_cursors = set()
    semantic = set()
    for frame in frames:
        body = frame["body"];receipt = frame["receipt"]
        raw_received = receipt["reference_first_complete_epoch_ns"] / 1e9
        require(raw_received >= origin, "raw frame receipt precedes common run origin")
        reasons = set(frame["diagnostics"])
        for event in evidence["events"]:
            if event["known_at_collector_monotonic_ns"] <= frame["verification_known_at_collector_monotonic_ns"]:
                reasons.update(event["reasons"])
        semantic.update(reasons & LIMITATIONS)
        require(not reasons-LIMITATIONS, "continuous source/audit/clock discontinuity cannot supply native features")
        before, after = body["audit"]["position_before"], body["audit"]["position_after"]
        require((before["device"], before["inode"]) == inode == (after["device"], after["inode"]) and
                before["offset"] == start_offset+len(raw), "native proof requires one actual contiguous audit inode slice")
        for span in body["audit"]["spans"]:
            require((span["device"], span["inode"]) == inode and span["offset"] == start_offset+len(raw),
                    "native audit physical span is discontinuous")
            raw.extend(monitor.decode64(span["raw_base64"], monitor.MAX_AUDIT_BYTES))
        require(after["offset"] == start_offset+len(raw) and len(raw) <= MAX_SOURCE, "bounded complete native audit prefix required")
        for record in body["journal"]["records"]:
            row = journal_row(record)
            if row is None:excluded += 1;continue
            rows.append(row);raw_receipts[row["__CURSOR"]] = raw_received
        require(len(rows) <= MAX_ROWS, "native journal prefix capacity exceeded")
        capture = {"schema_version": 1, "collector": "root-native-journal-audit-v1", "asset_id": asset, "boot_id": boot,
            "native_start_epoch": frames[0]["body"]["capture"]["start_epoch_ns"]/1e9,
            "current_frame_start_epoch": body["capture"]["start_epoch_ns"]/1e9,
            "native_end_epoch": body["capture"]["end_epoch_ns"]/1e9,
            "audit_start_offset": start_offset, "audit_end_offset": start_offset+len(raw),
            "artifacts": [{"path": "audit.log", "bytes": len(raw)}]}
        source, pending, resolved, clocks = prefix_source(publication, rows, bytes(raw), capture,
            received=raw_received, manifest_sha=manifest_sha, resolved_cursors=resolved_cursors)
        resolved_cursors.update(resolved)
        for fact in source.facts:
            clock = clocks[fact["event_id"]]
            available = max(raw_received, publication.available_epoch, clock["available_epoch"])
            require(origin <= fact["occurred_epoch"] <= available, "native occurrence/proof receipt order invalid")
            require(fact["occurred_epoch"]+clock["measured"]["uncertainty_s"] <= available,
                    "source clock uncertainty extends after proof availability")
            identifier = fact["event_id"]
            if identifier in first:continue
            proof = next(p for p in source.proof if p.get("event_id") == identifier)
            first[identifier] = {"proof_complete_first_receipt_epoch": available,
                "raw_first_receipt_epoch": raw_receipts[proof["journal_cursor"]],
                "raw_journal_first_frame_receipt_epoch": raw_receipts[proof["journal_cursor"]],
                "raw_support_prefix_frame_receipt_epoch": raw_received, "support_through_frame_seq": body["seq"],
                "support_frame_sha256": frame["frame_sha256"], "native_kernel_proof": proof,
                "original_mapped_occurred_epoch": fact["occurred_epoch"], **publication.provenance,
                "clock_sha256": clock["clock_sha256"], "clock_receipt_sha256": clock["clock_receipt_sha256"],
                "source_clock_sha256": clock["clock_sha256"], "clock_uncertainty_s": clock["measured"]["uncertainty_s"],
                "clock_first_complete_epoch": clock["available_epoch"]}
            frozen_facts[identifier] = fact;frozen_proofs[identifier] = proof
            frozen_associations[identifier] = source.envelopes_by_event[identifier]
    require(not source.envelopes_by_event or len(first) > 0, "unresolved_native_evidence")
    # A missing kernel proof may not silently delete a native candidate from
    # the dataset denominator. The raw capsule survives; preparation refuses.
    require(not pending, "unresolved_native_evidence")
    # A later calibration must never remap a fact already admitted using an
    # earlier independently acquired capsule. Publish only facts whose ENTIRE
    # proof was available at each actual reference watermark.
    for available in sorted({row["proof_complete_first_receipt_epoch"] for row in first.values()}):
        identifiers = [identifier for identifier, row in first.items()
                       if row["proof_complete_first_receipt_epoch"] <= available]
        current = replace(source, received=available,
            facts=[frozen_facts[i] for i in identifiers], proof=[frozen_proofs[i] for i in identifiers],
            envelopes_by_event={i:frozen_associations[i] for i in identifiers})
        states.append((available, current, [i for i in identifiers if first[i]["proof_complete_first_receipt_epoch"] == available]))
    return states, first, {"asset_id": asset, "accepted_frames": len(frames), "native_journal_rows": len(rows),
        "excluded_non_native_journal_records": excluded, "semantic_limitations": sorted(semantic),
        "source_snapshot_sha256": stream.snapshot_sha256}


def reconstruct(payloads, manifest):
    profile = v2.strict_json(payloads["profile.json"]);protected._no_truth(profile);reference = clock_id(profile)
    origin, width = finite(manifest["run_start_epoch"]), finite(manifest["window_seconds"])
    require(width > 0, "positive native window duration required")
    require(isinstance(manifest["sources"], list) and 1 <= len(manifest["sources"]) <= 2,
            "bounded independently captured episode source inventory required")
    states, arrivals, quality, assets = [], {}, [], set()
    with tempfile.TemporaryDirectory(prefix="continuous-native-readmission-") as directory:
        for number, entry in enumerate(manifest["sources"]):
            closed(entry, {"monitor_files", "monitor_pins", "publication_files", "publication_receipt", "clocks"})
            source_files = {name: payloads[path] for name, path in entry["monitor_files"].items()}
            public_files = {name: payloads[path] for name, path in entry["publication_files"].items()}
            clock_pairs = []
            require(isinstance(entry["clocks"], list), "independent clock capsule list required")
            for item in entry["clocks"]:
                closed(item, {"clock", "receipt"});clock_pairs.append((payloads[item["clock"]], payloads[item["receipt"]]))
            publication = read_publication(public_files, payloads[entry["publication_receipt"]], clock_pairs, profile, reference)
            asset = publication.manifest["asset_id"]
            require(asset not in assets, "one independently captured stream per asset in an episode capsule required")
            assets.add(asset)
            admitted = _admit_stream(source_files, entry["monitor_pins"], Path(directory)/str(number))
            projected, first, report = _project_source(admitted, publication, v2.strict_json(source_files["enrollment.json"]),
                                                       entry["monitor_pins"]["sha256"], origin)
            require(not set(first)&set(arrivals), "native event replay across raw streams")
            states.extend((received, asset, ordinal, source, new) for ordinal, (received, source, new) in enumerate(projected))
            arrivals.update(first);quality.append(report)
    require(bool(arrivals), "no_native_observations")
    facts = {fact["event_id"]: fact for _, _, _, source, _ in states for fact in source.facts}
    current, assessments, bindings, event_rows, provenance = {}, {}, [], [], {}
    grouped = defaultdict(list)
    for state in states:grouped[state[0]].append(state)
    for watermark, incoming in sorted(grouped.items()):
        selected = set()
        for _, asset, _, source, new in sorted(incoming, key=lambda x: (x[1], x[2])):
            current[asset] = source;selected.update(new)
        if not selected:continue
        windows, candidate_assessments, candidate_bindings, candidate_proof = context.derive(list(current.values()), profile, origin, width)
        for row in windows:
            event_rows.extend({**event, "native_observation": facts[event["event_id"]], "run_start_epoch": origin}
                              for event in row["events"] if event["event_id"] in selected)
        bindings.extend(binding for binding in candidate_bindings if binding["selector"]["event_id"] in selected)
        for identifier in selected:
            require(identifier in candidate_assessments and identifier not in assessments, "canonical native event association missing/replayed")
            assessments[identifier] = candidate_assessments[identifier]
            provenance[identifier] = {**candidate_proof[identifier], **arrivals[identifier],
                "reference_clock_id": reference,
                "actual_transport_certificate_sha256": current[facts[identifier]["asset_id"]].envelopes_by_event[identifier]["actual_transport_certificate_sha256"],
                "context_association_asof_proof_complete_epoch": watermark,
                "first_raw_receipt_retimed": False, "future_context_backfill_used": False,
                "capture_slice_semantics": "compatibility_view_of_original_contiguous_signed_audit_spans_not_a_legacy_capture"}
    rows = build_windows(event_rows, window_seconds=width, identity_enrichment={"bindings": bindings})
    validate_native_windows(rows)
    require(set(facts) == set(assessments) == set(arrivals), "complete native proof inventory differs")
    derived, captures = {}, []
    by_sensor = defaultdict(list)
    for fact in facts.values():by_sensor[fact["sensor_id"]].append(fact)
    for number, (sensor, sensor_facts) in enumerate(sorted(by_sensor.items())):
        name = f"sensor-{number:02d}.native.jsonl"
        raw = b"".join(encoded(fact) for fact in sorted(sensor_facts, key=lambda v: (v["occurred_epoch"], v["event_id"])))
        derived[name] = raw
        captures.append({"sensor_id": sensor, "asset_id": sensor_facts[0]["asset_id"], "source": sensor_facts[0]["source"],
            "path": name, "sha256": v2.sha(raw), "captured_at_epoch": max(arrivals[f["event_id"]]["proof_complete_first_receipt_epoch"] for f in sensor_facts)})
    derived["collector.json"] = encoded({"schema_version": 1, "collector_id": profile["native_outcome_evidence"]["collector_id"],
                                         "run_start_epoch": origin, "captures": captures})
    derived["windows.jsonl"] = b"".join(encoded(row) for row in rows)
    derived["context-enrichment.json"] = encoded({"schema_version": 1, "assessments": {k: v.to_dict() for k, v in assessments.items()},
                                                  "bindings": bindings})
    public_bindings = {identifier: native_binding(fact, provenance[identifier]) for identifier, fact in facts.items()}
    derived["native-provenance.json"] = encoded({"schema_version": 1, "events": provenance, "sources": quality,
        "public_entity_bindings": public_bindings,
        "reference_clock_id": reference, "raw_frame_receipts_preserved": True, "live_computation_at_receipt_claimed": False})
    with tempfile.TemporaryDirectory(prefix="continuous-native-facts-") as directory:
        for name, raw in derived.items():(Path(directory)/name).write_bytes(raw)
        native = load_native_evidence(Path(directory)/"collector.json", profile)
        admit_native_windows(rows, profile, native)
    authorization = verified_context_admission(rows, profile, assessments,
        {"schema_version": 1, "kind": "independent_continuous_native_kernel_mtls_registry_prefix_replay_r08b",
         "events": provenance, "sources": quality, "reference_clock_id": reference,
         "public_entity_bindings": public_bindings})
    return rows, profile, native, authorization, derived, quality


def prepare(index_path, index_sha256, output):
    protected._check_output(output)
    index = v2.strict_json(read_file(index_path, index_sha256, 1024*1024))
    closed(index, {"schema_version", "kind", "protocol_sha256", "run_start_epoch", "window_seconds", "profile", "sources"})
    require(index["schema_version"] == 1 and index["kind"] == INDEX_KIND and index["protocol_sha256"] == PROTOCOL_SHA256,
            "independently pinned r08b continuous-native input index required")
    require(isinstance(index["sources"], list) and 1 <= len(index["sources"]) <= 2, "bounded DMZ/INTERNAL episode source inventory required")
    p = descriptor(index["profile"]);payloads = {"profile.json": read_file(p["path"], p["sha256"], 1024*1024)};sources = []
    for number, item in enumerate(index["sources"]):
        closed(item, {"monitor", "publication", "publication_receipt", "clocks"})
        pins = item["monitor"]
        closed(pins, {"path", "sha256", "enrollment_sha256", "public_key_sha256", "collector_source_sha256"})
        raw_manifest = read_file(pins["path"], pins["sha256"], 65536);raw_header = v2.strict_json(raw_manifest)
        monitor_files = {"capture.json": raw_manifest}
        require(set(raw_header["files_sha256"]) == monitor_collector.FILES, "original continuous-monitor raw inventory required")
        for name, pin in raw_header["files_sha256"].items():monitor_files[name] = read_file(Path(pins["path"]).parent/name, pin, MAX_PAYLOAD)
        pub = descriptor(item["publication"]);publication_raw = read_file(pub["path"], pub["sha256"], 65536)
        public_files = {"publication.json": publication_raw};public_header = v2.strict_json(publication_raw)
        require(set(public_header["files_sha256"]) == PUBLIC_NAMES, "original protected public context files required")
        for name, pin in public_header["files_sha256"].items():public_files[name] = read_file(Path(pub["path"]).parent/name, pin, 131072)
        entry = {"monitor_files": {}, "publication_files": {}, "monitor_pins": {k: pins[k] for k in pins if k != "path"}}
        for group, content in (("monitor_files", monitor_files), ("publication_files", public_files)):
            for name, raw in content.items():
                target = f"source-{number:03d}-"+("monitor-" if group == "monitor_files" else "publication-")+name
                payloads[target] = raw;entry[group][name] = target
        source = descriptor(item["publication_receipt"]);target = f"source-{number:03d}-publication_receipt.json"
        payloads[target] = read_file(source["path"], source["sha256"], 1024*1024);entry["publication_receipt"] = target
        require(isinstance(item["clocks"], list) and 1 <= len(item["clocks"]) <= 150, "bounded measured clock capsule list required")
        entry["clocks"] = []
        for ordinal, pair in enumerate(item["clocks"]):
            closed(pair, {"clock", "receipt"});names = {}
            for key in ("clock", "receipt"):
                source = descriptor(pair[key]);target = f"source-{number:03d}-clock-{ordinal:03d}-{key}.json"
                payloads[target] = read_file(source["path"], source["sha256"], 1024*1024);names[key] = target
            entry["clocks"].append(names)
        sources.append(entry)
    require(sum(map(len, payloads.values())) <= MAX_PAYLOAD, "continuous-native complete payload capacity exceeded")
    manifest = {"schema_version": 2, "kind": KIND, "protocol_sha256": index["protocol_sha256"], "input_index_sha256": index_sha256,
        "run_start_epoch": finite(index["run_start_epoch"]), "window_seconds": finite(index["window_seconds"]), "sources": sources,
        "first_receipt_preserved": True, "proof_complete_availability_preserved": True, "future_identity_enrichment_used": False,
        "ground_truth_used": False, "model_fitted": False,
        "coverage_quality": {"positive_observed_prefix": True, "whole_behavior": "unobserved", "healthy_idle_proved": False,
                             "state_path_admitted": False, "stream_discontinuity": False},
        "mtd_action_context": "not_supplied_no_action_effect_feature_claim", "live_inference_claimed": False}
    rows, _, native, _, derived, quality = reconstruct(payloads, manifest)
    payloads.update(derived)
    manifest.update(files_sha256={name: v2.sha(raw) for name, raw in payloads.items()}, event_count=len(native.facts), window_count=len(rows),
        captures=[{"manifest_sha256": source["monitor_pins"]["sha256"]} for source in sources], source_quality=quality)
    raw_manifest = encoded(manifest)
    with tempfile.TemporaryDirectory(prefix="continuous-native-selfcheck-", dir=Path(output).parent) as directory:
        root = Path(directory)
        for name, raw in {**payloads, "manifest.json": raw_manifest}.items():(root/name).write_bytes(raw)
        load_prepared(root.resolve(), v2.sha(raw_manifest), expected_inventory=manifest["files_sha256"])
    destination = protected._new_output(output)
    for name, raw in {**payloads, "manifest.json": raw_manifest}.items():
        with (destination/name).open("xb") as stream:stream.write(raw)
    return {"status": KIND, "manifest_sha256": v2.sha(raw_manifest), "windows_sha256": manifest["files_sha256"]["windows.jsonl"],
            "payload_artifacts": manifest["files_sha256"], "events": manifest["event_count"], "windows": manifest["window_count"]}


def load_prepared(root, manifest_sha256, *, expected_inventory=None, expected_windows_sha256=None):
    root = protected._canonical(root, directory=True)
    manifest = v2.strict_json(read_file(root/"manifest.json", manifest_sha256, 1024*1024))
    closed(manifest, {"schema_version", "kind", "protocol_sha256", "input_index_sha256", "run_start_epoch", "window_seconds", "sources",
        "first_receipt_preserved", "proof_complete_availability_preserved", "future_identity_enrichment_used", "ground_truth_used", "model_fitted",
        "coverage_quality", "mtd_action_context", "live_inference_claimed", "files_sha256", "event_count", "window_count", "captures", "source_quality"})
    require(manifest["schema_version"] == 2 and manifest["kind"] == KIND and manifest["protocol_sha256"] == PROTOCOL_SHA256
            and protected._digest(manifest["input_index_sha256"]), "continuous native prepared version/protocol mismatch")
    require(manifest["first_receipt_preserved"] is True and manifest["proof_complete_availability_preserved"] is True and
            all(manifest[k] is False for k in ("future_identity_enrichment_used", "ground_truth_used", "model_fitted", "live_inference_claimed")),
            "continuous native target/receipt scope mismatch")
    inventory = manifest["files_sha256"]
    require(isinstance(inventory, dict) and len(inventory) <= 1024 and
            {p.name for p in root.iterdir()} == {"manifest.json", *inventory}, "exact self-contained continuous native inventory required")
    if expected_inventory is not None:require(inventory == expected_inventory, "independently reserved continuous native inventory differs")
    if expected_windows_sha256 is not None:require(inventory.get("windows.jsonl") == expected_windows_sha256, "independently reserved native windows differ")
    payloads = {filename(name): read_file(root/name, pin, MAX_PAYLOAD) for name, pin in inventory.items()}
    require(sum(map(len, payloads.values())) <= MAX_PAYLOAD, "continuous native aggregate payload capacity")
    rows, profile, native, authorization, derived, quality = reconstruct(payloads, manifest)
    raw_names = {"profile.json"}
    for source in manifest["sources"]:
        raw_names.update(source["monitor_files"].values());raw_names.update(source["publication_files"].values())
        raw_names.add(source["publication_receipt"])
        for pair in source["clocks"]:raw_names.update(pair.values())
    require(set(inventory) == raw_names | set(derived), "unreserved native payload or missing source bytes")
    require(all(payloads[name] == raw for name, raw in derived.items()) and manifest["event_count"] == len(native.facts)
            and manifest["window_count"] == len(rows) and manifest["source_quality"] == quality,
            "prepared continuous native facts/context/windows differ from independent source replay")
    require(manifest["captures"] == [{"manifest_sha256": entry["monitor_pins"]["sha256"]} for entry in manifest["sources"]],
            "continuous native capture lineage differs")
    require(manifest["coverage_quality"] == {"positive_observed_prefix": True, "whole_behavior": "unobserved", "healthy_idle_proved": False,
            "state_path_admitted": False, "stream_discontinuity": False}, "positive native facts cannot claim complete behaviour coverage")
    return rows, profile, native, manifest, authorization


def load_authorized_observations(entry):
    """One protected dataset ingress for real HTTP prefixes and native streams.

    HTTP requests remain their genuine protected-file polling source. They are
    never renamed as journald/native facts. Distinct LDAP and mTLS sessions are
    not joined using a private case ID. The cohort layer audits partitions,
    scope/clock enrollment and complete reservations before this body read.
    """
    require(isinstance(entry, dict) and "payload_artifacts" in entry and "windows_sha256" in entry,
            "complete independently reserved measured source payload required")
    manifest = v2.strict_json(read_file(entry["prepared_manifest"], entry["prepared_manifest_sha256"], 8*1024*1024))
    if manifest.get("kind") == KIND:
        return load_prepared(Path(entry["prepared_manifest"]).parent, entry["prepared_manifest_sha256"],
            expected_inventory=entry["payload_artifacts"], expected_windows_sha256=entry["windows_sha256"])
    if manifest.get("kind") == HTTP_KIND:
        import continuous_http_r08b
        return continuous_http_r08b.load_prepared(Path(entry["prepared_manifest"]).parent,
            entry["prepared_manifest_sha256"], expected_inventory=entry["payload_artifacts"],
            expected_windows_sha256=entry["windows_sha256"])
    if manifest.get("kind") == INCREMENTAL_HTTP_KIND:
        import incremental_http_r08b
        return incremental_http_r08b.load_prepared(Path(entry["prepared_manifest"]).parent,
            entry["prepared_manifest_sha256"], expected_inventory=entry["payload_artifacts"],
            expected_windows_sha256=entry["windows_sha256"])
    raise ValueError("only protected actual V2 HTTP prefixes or continuous native r08b sources are enrolled")


def prepare_http(index_path, index_sha256, output):
    """New HTTP kind; never reinterpret an existing protected V2 capsule."""
    import continuous_http_r08b
    return continuous_http_r08b.prepare(index_path,index_sha256,output)


def prepare_incremental_http(index_path,index_sha256,output):
    import incremental_http_r08b
    return incremental_http_r08b.prepare(index_path,index_sha256,output)
