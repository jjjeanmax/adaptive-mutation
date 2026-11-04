"""Replay actual native-v2 authentication and signed authorization evidence.

No serialized assessment/flag is promoted into a typed assessment. Every one
is independently recomputed AFTER the existing kernel/Journal proof mapper.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import sys

from native_v2_contract import (ASSETS, CANONICAL_ACTION_MAP, CONFIG, IDENTIFIER, LAB, PRODUCER,
    PUBLIC_KEY, REGISTRY, UNIT, action, auth_key, canonical, load_base, registry_reference,
    sha, strict_json, validate_enrollment)

if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import authz_context
from enterprise_context import build_windows

RAW_NAMES = {"capture.json", "journal.jsonl", "audit.log", "native-enrollment.json",
             "signed-registry.json", "issuer.pub", "context-enrollment.json"}
ARTIFACT_NAMES = RAW_NAMES - {"capture.json"}
CAPTURE_KIND = "root_native_authorization_capture_v2"


def finite(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("finite native-v2 source time required")
    return float(value)


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != expected:raise ValueError("native-v2 source schema mismatch")


def verify_receipt(raw, files, asset, calibration):
    receipt = strict_json(raw)
    fields(receipt, {"schema_version", "asset_id", "raw_manifest_sha256", "reference_before_epoch", "reference_received_epoch",
        "metadata_reference_received_epoch", "qpc_duration_ns", "receipt_kind", "files", "not_controller_response_or_capture_end"})
    if (receipt["schema_version"] != 2 or receipt["asset_id"] != asset
            or receipt["receipt_kind"] != "first_complete_operator_raw_authorization_acquisition_v2"
            or receipt["not_controller_response_or_capture_end"] is not True or set(receipt["files"]) != RAW_NAMES
            or receipt["raw_manifest_sha256"] != sha(files["capture.json"])):
        raise ValueError("native-v2 requires actual complete raw+registry first acquisition")
    before, metadata, received = map(finite, (receipt["reference_before_epoch"], receipt["metadata_reference_received_epoch"], receipt["reference_received_epoch"]))
    if not before <= metadata <= received or type(receipt["qpc_duration_ns"]) is not int or receipt["qpc_duration_ns"] < 0:
        raise ValueError("native-v2 acquisition interval invalid")
    for name, item in receipt["files"].items():
        fields(item, {"reference_before_epoch", "reference_received_epoch", "qpc_duration_ns", "sha256", "bytes"})
        if (item["sha256"] != sha(files[name]) or item["bytes"] != len(files[name])
                or not before <= finite(item["reference_before_epoch"]) <= finite(item["reference_received_epoch"]) <= received
                or type(item["qpc_duration_ns"]) is not int or item["qpc_duration_ns"] < 0):
            raise ValueError("native-v2 actual per-file acquisition mismatches pinned raw bytes")
    for sample in calibration["samples"]:
        if finite(sample["reference_after_epoch"]) > received:raise ValueError("future clock sample cannot enrich a first receipt")
    return received, receipt


def custody(meta, raw, path):
    fields(meta, {"path", "uid", "gid", "mode", "device", "inode", "bytes", "sha256"})
    if (meta["path"] != str(path) or meta["uid"] != 0 or type(meta["mode"]) is not int or meta["mode"] & 0o022
            or meta["bytes"] != len(raw) or meta["sha256"] != sha(raw)):
        raise ValueError("independent root authorization publication custody mismatch")


@dataclass
class ObservedSource:
    files: dict
    manifest: dict
    manifest_sha: str
    registry: object
    context_enrollment: dict
    received: float
    receipt_sha: str
    calibration: dict
    facts: list
    proof: list
    envelopes_by_event: dict
    auth_by_session: dict
    issuer_by_session: dict
    auth_ref_by_session: dict


def read_source(files: dict, clock_raw: bytes, receipt_raw: bytes, profile: dict, origin: float) -> ObservedSource:
    if set(files) != RAW_NAMES or any(not isinstance(raw, bytes) or len(raw) > 32*1024*1024 for raw in files.values()):
        raise ValueError("exact bounded native-v2 raw inventory required")
    manifest = strict_json(files["capture.json"])
    expected = {"schema_version", "kind", "native_unit", "journal_identifier", "asset_id", "boot_id",
        "native_start_epoch", "native_end_epoch", "native_start_monotonic_ns", "native_end_monotonic_ns",
        "audit_device", "audit_inode", "audit_start_offset", "audit_end_offset", "audit_initial_status", "audit_final_status",
        "registry_reference", "protected_custody_before", "protected_custody_after", "artifacts"}
    fields(manifest, expected)
    if (manifest["schema_version"] != 2 or manifest["kind"] != CAPTURE_KIND or manifest["native_unit"] != UNIT
            or manifest["journal_identifier"] != IDENTIFIER or manifest["asset_id"] not in ASSETS):
        raise ValueError("native-v2 captured source version/unit not enrolled")
    asset = manifest["asset_id"]
    if manifest["protected_custody_before"] != manifest["protected_custody_after"]:
        raise ValueError("authorization publication changed during capture")
    for name, key, path in (("signed-registry.json", "signed_registry", REGISTRY),
                            ("issuer.pub", "issuer_public_key", PUBLIC_KEY), ("context-enrollment.json", "context_enrollment", CONFIG)):
        custody(manifest["protected_custody_before"][key], files[name], path)
    descriptors = manifest["artifacts"]
    if not isinstance(descriptors, list) or len(descriptors) != len(ARTIFACT_NAMES) or {d["path"] for d in descriptors} != ARTIFACT_NAMES:
        raise ValueError("native-v2 independent capture artifact inventory mismatch")
    for item in descriptors:
        fields(item, {"path", "sha256", "bytes"})
        if item["sha256"] != sha(files[item["path"]]) or item["bytes"] != len(files[item["path"]]):
            raise ValueError("native-v2 independent raw artifact digest mismatch")
    if manifest["audit_end_offset"] - manifest["audit_start_offset"] != len(files["audit.log"]):
        raise ValueError("native-v2 independent raw audit slice boundaries differ")
    for status in (manifest["audit_initial_status"], manifest["audit_final_status"]):
        if status.get("enabled") != "1" or status.get("lost") != "0" or status.get("backlog") != "0":
            raise ValueError("native-v2 kernel audit unavailable/lost/backlogged")
    contract = profile["native_authorization_contract"]
    enrollment = validate_enrollment(strict_json(files["context-enrollment.json"]))
    if (enrollment["asset_id"] != asset or enrollment["issuer_id"] != contract["issuer_id"]
            or enrollment["public_key_sha256"] != contract["public_key_sha256"]):
        raise ValueError("native-v2 independently captured issuer enrollment mismatch")
    registry = authz_context.verify_registry(files["signed-registry.json"], files["issuer.pub"],
        expected_issuer=contract["issuer_id"], expected_public_key_sha256=contract["public_key_sha256"])
    if registry_reference(registry) != manifest["registry_reference"]:raise ValueError("native-v2 captured registry version mismatch")
    proof_base = load_base("evidence.py")
    calibration = strict_json(clock_raw)
    clock = proof_base.clock_calibration(calibration, asset, manifest["boot_id"])
    if not clock["valid_raw_start_epoch"] <= finite(manifest["native_start_epoch"]) <= finite(manifest["native_end_epoch"]) <= clock["valid_raw_end_epoch"]:
        raise ValueError("native-v2 measured clocks must bracket the complete capture")
    received, _ = verify_receipt(receipt_raw, files, asset, calibration)
    native_enrollment = strict_json(files["native-enrollment.json"])
    if native_enrollment["asset_id"] != asset:raise ValueError("native-v2 authenticated transport asset mismatch")
    rows, envelope_by_cursor, seen = [], {}, set()
    for line in files["journal.jsonl"].split(b"\n"):
        if not line:continue
        original = strict_json(line)
        if original.get("SYSLOG_IDENTIFIER") != IDENTIFIER:continue
        if original.get("__CURSOR") in seen:raise ValueError("native-v2 repeated Journal cursor")
        seen.add(original.get("__CURSOR"))
        envelope = strict_json(original["MESSAGE"])
        fields(envelope, {"schema_version", "producer", "asset_id", "native", "registry_reference", "authenticator",
            "operation_observation", "producer_assessment", "selected_outgoing_certificate_sha256"})
        if (envelope["schema_version"] != 2 or envelope["producer"] != PRODUCER or envelope["asset_id"] != asset
                or envelope["registry_reference"] != registry_reference(registry)):
            raise ValueError("native-v2 actual producer/registry reference mismatch")
        # Explicit v2 subprotocol projection. Trusted underscore metadata,
        # Journal cursor, actual native body and every timestamp remain intact.
        projected = {**original, "SYSLOG_IDENTIFIER": "lab02-native-state", "MESSAGE": canonical(envelope["native"]).decode()}
        proof_base.validate_journal(projected, native_enrollment)
        rows.append(projected)
        envelope_by_cursor[original["__CURSOR"]] = (envelope, original)
    context_projection = {"schema_version": 1, "collector": "root-native-journal-audit-v1",
        **{key: manifest[key] for key in ("asset_id", "boot_id", "native_start_epoch", "native_end_epoch", "audit_start_offset", "audit_end_offset")},
        "artifacts": [{"path": "audit.log", "bytes": len(files["audit.log"])}]}
    audits = proof_base.parse_audit(files["audit.log"].decode().split("\n"))
    facts, proofs = proof_base.project(rows, audits, native_enrollment, calibration,
                                      include_collection=True, capture_context=context_projection)
    by_event = {}
    auths, issuers, refs = {}, {}, {}
    for projected in rows:
        envelope, original = envelope_by_cursor[projected["__CURSOR"]]
        native = envelope["native"]; key = tuple(native[k] for k in ("boot_id", "process_ref", "session_id"))
        if native["operation"] == "authentication" and native["result"] == "success":
            if key in auths:raise ValueError("ambiguous actual native-v2 authenticator")
            peer = native["peer_certificate_sha256"]
            expected_auth = {"method": "mutual_tls", "peer_certificate_sha256": peer,
                             "server_session_id": native["session_id"], "authentication_record_key": auth_key(native, peer)}
            if envelope["authenticator"] != expected_auth:raise ValueError("native-v2 authenticator export is not actual TLS peer/session")
            auths[key] = envelope
            refs[key] = "journal-auth-v2-" + sha(canonical({"cursor": original["__CURSOR"], "boot": native["boot_id"], "asset": asset}))
            issuers[key] = "native-mtls-issuer-v2-" + sha(canonical([asset, native["boot_id"], UNIT, native["process_ref"]]))
    for projected in rows:
        envelope, original = envelope_by_cursor[projected["__CURSOR"]]
        native = envelope["native"]; key = tuple(native[k] for k in ("boot_id", "process_ref", "session_id"))
        auth = auths.get(key)
        peer = auth["native"]["peer_certificate_sha256"] if auth else None
        expected_auth = {"method": "mutual_tls", "peer_certificate_sha256": peer, "server_session_id": native["session_id"],
                         "authentication_record_key": auth_key(native, peer) if peer else None}
        target, operation = action(native, asset)
        observation = {"asset_id": target, "operation": operation, "server_epoch": native["occurred_epoch"]}
        assessment = authz_context.assess_context(registry, peer_certificate_sha256=peer, **observation)
        if envelope["authenticator"] != expected_auth or envelope["operation_observation"] != observation:
            raise ValueError("native-v2 action context does not bind its own actual authenticated session")
        if envelope["producer_assessment"] != assessment.to_dict():
            raise ValueError("native-v2 producer flags differ from independent signed-registry recomputation")
        identifier = "native-" + sha(canonical({"cursor": original["__CURSOR"], "boot": native["boot_id"], "asset": asset}))
        # The shared mapper uses ensure_ascii=True/default digest spelling for
        # these ASCII identifiers. Its returned IDs are the authority below.
        for fact, proof in ((fact, next(p for p in proofs if p.get("event_id") == fact["event_id"])) for fact in facts):
            if proof["journal_cursor"] == original["__CURSOR"]:
                by_event[fact["event_id"]] = {"envelope": envelope, "journal": original,
                    "auth_key": key, "transport_assessment": assessment, "actual_authentication_ref": refs.get(key),
                    "actual_issuer_sensor_id": issuers.get(key), "original_raw_journal_sha256": sha(canonical(original))}
    if set(by_event) != {fact["event_id"] for fact in facts}:raise ValueError("native-v2 canonical facts lack actual raw envelope association")
    if any(not finite(origin) <= fact["occurred_epoch"] <= received for fact in facts):
        raise ValueError("native-v2 source epoch lies outside actual common-origin/first-receipt bounds")
    return ObservedSource(files, manifest, sha(files["capture.json"]), registry, enrollment, received, sha(receipt_raw),
                          calibration, facts, proofs, by_event, auths, issuers, refs)


def derive(sources: list[ObservedSource], profile: dict, origin: float, width: float):
    facts = [fact for source in sources for fact in source.facts]
    if len({fact["event_id"] for fact in facts}) != len(facts):raise ValueError("native-v2 replayed canonical source fact")
    owner = {fact["event_id"]: source for source in sources for fact in source.facts}
    assignments, bindings, events, provenance = {}, [], [], {}
    for fact in sorted(facts, key=lambda item: (owner[item["event_id"]].received, item["occurred_epoch"], item["event_id"])):
        source = owner[fact["event_id"]]; detail = source.envelopes_by_event[fact["event_id"]]
        key = detail["auth_key"]; origin_source, origin_detail = source, detail
        chain, reason = [], "direct_actual_mutual_tls"
        if fact["asset_id"] == "INTERNAL":
            candidates = []
            for remote in facts:
                if remote["operation"] != "remote_connection" or remote["asset_id"] != "DMZ":continue
                remote_source = owner[remote["event_id"]]
                if remote_source.received > source.received:continue
                common = (remote["connection_id"], remote["auth_session_id"], remote["source_asset_id"], remote["target_asset_id"])
                target = [item for item in source.facts if item["operation"] in {"remote_authentication", "remote_session_open"}
                    and item["session_id"] == fact["session_id"] and item["boot_id"] == fact["boot_id"] and item["process_ref"] == fact["process_ref"]
                    and (item["connection_id"], item["auth_session_id"], item["source_asset_id"], item["target_asset_id"]) == common]
                executions = [item for item in remote_source.facts if item["operation"] == "execution_context"
                    and all(item[k] == remote[k] for k in ("boot_id", "process_ref", "session_id")) and item["result"] == "success"]
                if {item["operation"] for item in target} != {"remote_authentication", "remote_session_open"} or len(target) != 2 or len(executions) != 1:continue
                original = remote_source.envelopes_by_event[remote["event_id"]]
                original_key = original["auth_key"]
                actor_peer = remote_source.auth_by_session[original_key]["native"]["peer_certificate_sha256"]
                receiver_peer = source.auth_by_session[key]["native"]["peer_certificate_sha256"]
                mapping = [row for row in remote_source.context_enrollment["outgoing_credentials"] if row["peer_certificate_sha256"] == actor_peer]
                if len(mapping) != 1 or mapping[0]["certificate_sha256"] != receiver_peer or original["envelope"]["selected_outgoing_certificate_sha256"] != receiver_peer:continue
                candidates.append((remote_source, original, [executions[0]["event_id"], remote["event_id"], *[item["event_id"] for item in target]]))
            if len(candidates) == 1:
                origin_source, origin_detail, chain = candidates[0]
                reason = "verified_original_actor_via_native_remote_chain_at_first_receipt"
            else:
                origin_source = origin_detail = None
                reason = "original_actor_unknown_or_not_received_at_first_watermark"
        raw_epoch = detail["envelope"]["native"]["occurred_epoch"]
        peer = (origin_source.auth_by_session[origin_detail["auth_key"]]["native"]["peer_certificate_sha256"]
                if origin_source is not None else None)
        assessment = authz_context.assess_context(source.registry, peer_certificate_sha256=peer,
            asset_id=fact["asset_id"], operation=CANONICAL_ACTION_MAP[fact["operation"]], server_epoch=raw_epoch)
        if origin_source is not None and origin_source is not source:
            upstream = authz_context.assess_context(origin_source.registry, peer_certificate_sha256=peer,
                asset_id="DMZ", operation="open_session", server_epoch=origin_detail["envelope"]["native"]["occurred_epoch"])
            if not upstream.available or assessment.to_dict()["principal_id"] != upstream.to_dict()["principal_id"]:
                assessment = authz_context.assess_context(source.registry, asset_id=fact["asset_id"],
                    operation=CANONICAL_ACTION_MAP[fact["operation"]], server_epoch=raw_epoch)
                origin_source = origin_detail = None; reason = "original_actor_registry_identity_unavailable_or_conflicting"
        assignments[fact["event_id"]] = assessment
        actual_origin = origin_detail if origin_detail is not None else detail
        actual_key = actual_origin["auth_key"]
        actual_source = origin_source if origin_source is not None else source
        sid = actual_source.auth_by_session[actual_key]["native"]["session_id"]
        binding = {"verified": True, "authority": "trusted_proxy" if chain else "application",
            "namespace": "lab02-native-authenticated-session-v2", "issuer_sensor_id": actual_source.issuer_by_session[actual_key],
            "server_session_id": sid, "entity_kind": "authenticated_session" if assessment.available else "server_session",
            "selector": {"event_id": fact["event_id"], "sensor_id": fact["sensor_id"]},
            "valid_from_epoch": fact["occurred_epoch"], "valid_until_epoch": math.nextafter(fact["occurred_epoch"], math.inf),
            "source_context": assessment.source_context}
        if assessment.available:
            binding.update(principal_id=assessment.to_dict()["principal_id"], authentication_proof={"method": "mutual_tls",
                "sensor_id": binding["issuer_sensor_id"], "evidence_ref": actual_source.auth_ref_by_session[actual_key]})
        bindings.append(binding)
        events.append({"event_id": fact["event_id"], "sensor_id": fact["sensor_id"], "asset_id": fact["asset_id"],
            "source": fact["source"], "operation": fact["operation"], "result": fact["result"], "session_id": fact["session_id"],
            "target": fact.get("target_asset_id", fact["asset_id"]), "occurred_epoch": fact["occurred_epoch"],
            "occurred_s": fact["occurred_epoch"] - origin, "received_s": source.received - origin,
            "run_start_epoch": origin, "native_observation": fact, "source_context": {}})
        provenance[fact["event_id"]] = {"association": reason, "actual_transport_assessment": detail["transport_assessment"].to_dict(),
            "actual_transport_authentication_ref": detail["actual_authentication_ref"], "actual_transport_server_session_id": fact["session_id"],
            "origin_authentication_ref": actual_source.auth_ref_by_session[actual_key] if origin_source else None,
            "origin_authentication_issuer": binding["issuer_sensor_id"] if origin_source else None,
            "origin_server_session_id": sid if origin_source else None, "original_actor_certificate_sha256": peer,
            "complete_native_chain_event_ids": chain, "source_raw_manifest_sha256": actual_source.manifest_sha,
            "target_raw_manifest_sha256": source.manifest_sha, "source_first_receipt_epoch": actual_source.received,
            "target_first_receipt_epoch": source.received, "actual_raw_server_epoch": raw_epoch,
            "unchanged_mapped_occurred_epoch": fact["occurred_epoch"], "assessment": assessment.to_dict()}
    windows = build_windows(events, window_seconds=width, identity_enrichment={"bindings": bindings})
    return windows, assignments, bindings, provenance
