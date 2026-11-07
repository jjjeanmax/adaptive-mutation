"""Pending exact-entity ends from original source/control receipts, never GT.

The returned (canonical bytes, SHA256) pairs have the existing normalizer's
closed end schema. Their hashes AND original basis hashes still require an
independent review. A horizon is not a session close, expiry or capture end.
Controller/clock bytes are externally pinned observations, not source proof.
"""
from __future__ import annotations

import importlib
from pathlib import Path
import sys

import postcapture_annotation_v4 as annotation

canonical, sha, need = annotation.canonical, annotation.sha, annotation.need
CLOCK_HELPER_SHA = "9e9a4ae7fedaf54d9e6168d514316fd2df964ba50e89eade03a2974cb16da5c4"


def _read(raw, pin):
    return annotation._read((raw, pin))[0]


def _end(entity, reason, bracket, basis, clock):
    annotation.contract.bracket(bracket)
    for pin in (basis, clock): annotation.plan.pin(pin)
    value = {"kind": "independent_exact_entity_end_or_horizon_v4", "entity": entity,
        "reason": reason, "occurrence_bracket": bracket,
        "basis_receipt_sha256": basis, "clock_receipt_sha256": clock}
    raw = canonical(value)
    return raw, sha(raw)


def _select(available, requested):
    if requested is None: return sorted(available)
    need(type(requested) in (list, tuple) and all(type(e) is dict and
         set(e) == annotation.contract.ENTITY_FIELDS for e in requested), "exact_entities_required")
    keys = [canonical(e) for e in requested]
    need(len(keys) == len(set(keys)) and set(keys) <= set(available), "requested_entity_missing_or_duplicate")
    return sorted(keys)


def pending_API_ends(api_batch, original_journal_raw, *, original_journal_sha256, exact_entities=None):
    """Retirement from actual before/after SID; otherwise last source outcome.

    The complete original JSONL prefix is checked against the genuine batch,
    including every envelope byte, sequence, record digest and retained claim.
    No client old-SID claim, allowlist or benign-role assumption is used.
    """
    API, _ = annotation.oracle.providers()
    import request_response_correlation_v3 as wire
    need(type(api_batch) is API.VerifiedAPIBatchV3, "genuine_full_API_batch_required")
    value = api_batch.authorized_record()
    annotation.plan.pin(original_journal_sha256)
    need(type(original_journal_raw) is bytes and len(original_journal_raw) <= 32*1024*1024 and
         sha(original_journal_raw) == original_journal_sha256 and
         (not original_journal_raw or original_journal_raw.endswith(b"\n")), "complete_original_journal_required")
    lines = original_journal_raw.splitlines()
    need(len(lines) == len(value["prefix_record_hashes"]) == value["all_record_count"], "complete_source_prefix_required")
    rows = {}
    for sequence, (line, pin) in enumerate(zip(lines, value["prefix_record_hashes"]), 1):
        need(sha(line) == pin, "typed_prefix_byte_mismatch")
        envelope = API.strict(line); row = envelope["api_record_v2"]
        need(envelope["producer_id"] == value["source_epoch"]["producer_id"] and
             envelope["sequence"] == row["sequence"] == sequence and
             envelope["record_sha256"] == sha(wire.canonical(row)), "source_record_binding_mismatch")
        rows[pin] = row
    groups, retirements = {}, {}
    for event in value["events"]:
        row = rows[event["envelope_sha256"]]
        need(sha(wire.canonical(row)) == event["record_sha256"] and wire.claim_for_record(row,
             producer_enrollment_canonical_sha256=event["actual_claim"]["producer_enrollment_canonical_sha256"]) ==
             event["actual_claim"], "original_row_claim_mismatch")
        entity = annotation._entity(event, value["source_epoch"], value["reference_clock_id"], API=True)
        key = canonical(entity); groups.setdefault(key, []).append(event)
        auth, before, after = row["authentication"], row["session_before"], row["session_after"]
        if auth is not None and auth["result"] == "success":
            need(before is not None and after is not None and before["session_id"] != after["session_id"] and
                 after["session_id"] == entity["actual_server_session_id"], "actual_successful_SID_rotation_required")
            old = dict(entity, actual_server_session_id=before["session_id"])
            retirements.setdefault(canonical(old), []).append(event)
    result = []
    for key in _select(groups, exact_entities):
        matches = retirements.get(key, [])
        need(len(matches) <= 1, "ambiguous_old_SID_retirement")
        event = matches[0] if matches else max(groups[key], key=lambda e:e["source_sequence"])
        result.append(_end(API.strict(key), "old_SID_retirement" if matches else "declared_observation_horizon",
            [event["occurred_interval_lower_epoch"], event["occurred_interval_upper_epoch"]],
            event["raw_receipt_sha256"], event["clock_receipt_sha256"]))
    return result


def pending_native_horizons(native_series, native_enrollment, *, controller_raw, controller_sha256,
        clock_support_raw, clock_support_sha256, exact_entities=None):
    """Last successful client response mapped by the ORIGINAL four clocks.

    The original open-session response SID must identify an observed DMZ parent.
    An INTERNAL child must have genuine lineage to that exact parent, not merely
    share a certificate or principal. Original metadata authenticity/completeness
    remains the coordinator's responsibility and later independent review.
    """
    _, native = annotation.oracle.providers()
    need(type(native_series) is native.VerifiedNativeV3Series and type(native_enrollment) is native.NativeV3Enrollment,
         "genuine_native_series_and_enrollment_required")
    value = native_series.authorized_record(); profile = native_enrollment.authorized_record()["profile"]
    checked = native.verify_enrollment(profile, expected_profile_sha256=value["profile_sha256"])
    need(checked.authorized_record()["profile"] == profile, "native_enrollment_series_profile_mismatch")
    clock_id = profile["native_delegated_admission_v3"]["reference_clock_id"]
    control = _read(controller_raw, controller_sha256); clocks = _read(clock_support_raw, clock_support_sha256)
    directory = Path(__file__).resolve().parents[1]/"eve-ng-operator"
    need(sha((directory/"native_development_client_v4.py").read_bytes()) == CLOCK_HELPER_SHA, "original_client_clock_helper_changed")
    if str(directory) not in sys.path: sys.path.insert(0, str(directory))
    helper = importlib.import_module("native_development_client_v4")
    need(Path(helper.__file__).resolve() == directory/"native_development_client_v4.py", "wrong_client_clock_helper")
    recomputed = helper.client_clock_support_v4(clocks["normalized_console_JSON_first_receipts"], clock_id)
    need(clocks == recomputed, "original_client_clock_support_changed")
    records = control["control"]["records"]
    need(type(records) is list and records and records[0].get("operation") == "open_session" and
         records[0].get("result") == "success", "actual_successful_parent_open_response_required")
    successful = [r for r in records if r.get("result") == "success"]
    points = [r["operator_return_wall_ns"] for r in successful]
    monos = [r["operator_return_monotonic_ns"] for r in successful]
    need(all(type(p) is int and p > 0 for p in points+monos) and
         points == sorted(points) and monos == sorted(monos), "actual_ordered_response_returns_required")
    wall = points[-1]/1e9
    need(clocks["valid_raw_start_epoch"] <= wall <= clocks["valid_raw_end_epoch"], "response_return_outside_original_clock_support")
    bracket = [wall+clocks["offset_seconds"]-clocks["uncertainty_seconds"],
               wall+clocks["offset_seconds"]+clocks["uncertainty_seconds"]]
    parents = {canonical(e["entity"]):e["entity"] for e in value["events"] if e["entity"]["asset_id"] == "DMZ" and
        e["entity"]["server_session_id"] == records[0].get("response_session_claim")}
    need(len(parents) == 1, "original_parent_response_not_bound_to_exact_source_entity")
    parent = next(iter(parents.values())); available = {}
    for event in value["events"]:
        entity = event["entity"]; origin = event["origin_attribution"]
        linked = event["record_type"] == "lineage_update" and origin["status"] == "verified_parent_child_TLS_chain" and all(
            origin["origin_"+field] == parent[field] for field in ("asset_id", "boot_id", "process_ref", "server_session_id"))
        if entity != parent and not linked: continue
        epoch = value["source_epochs"][entity["asset_id"]]
        need(all(entity[k] == epoch[k] for k in ("asset_id", "boot_id", "producer_id")), "actual_entity_epoch_mismatch")
        exact = annotation._entity(event, epoch, clock_id)
        available[canonical(exact)] = exact
    return [_end(available[key], "declared_observation_horizon", bracket, controller_sha256, clock_support_sha256)
            for key in _select(available, exact_entities)]
