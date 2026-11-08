"""Pending per-row oracle metadata from genuine source objects, never labels.

Call once while the collection coordinator owns the actual verified providers.
An external root review must subsequently reserve the returned complete receipt
inventory and its original end/horizon evidence before the existing normalizer
can produce retrospective truth. No source object, label authority or fit is
manufactured here; missing/failed/unmatched observations remain explicit.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import cohort_plan_v4 as plan
import execution_contract_v4b as contract
import outcome_oracle_v4b as oracle
import phase_entry_normalization_v4 as normalizer

KIND = "pending_actual_postcapture_annotation_package_v4"
HERE = Path(__file__).resolve().parent


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def sha(raw): return hashlib.sha256(raw).hexdigest()
def need(value, reason):
    if not value: raise ValueError(reason)


def receipt(value):
    raw = canonical(value)
    return {"raw_json": raw.decode(), "sha256_raw": sha(raw)}


def _read(pair):
    need(type(pair) in (tuple, list) and len(pair) == 2, "original_receipt_bytes_and_pin_required")
    raw, digest = pair
    need(type(raw) is bytes and 0 < len(raw) <= 8*1024*1024, "bounded_original_receipt_bytes_required")
    plan.pin(digest); need(sha(raw) == digest, "original_receipt_pin_changed")
    return plan.strict(raw), digest


def _entity(event, source_epoch, reference_clock_id, *, API=False):
    return {"source_asset": "DMZ.API" if API else source_epoch["asset_id"],
        "source_boot_id": source_epoch["boot_id"], "source_producer_id": source_epoch["producer_id"],
        "actual_server_session_id": event["actual_claim"]["server_session_id"] if API else event["entity"]["server_session_id"],
        "target_scope": "DMZ.API" if API else source_epoch["asset_id"],
        "reference_clock_id": reference_clock_id}


def build_postcapture_candidates(*, api_batch, native_series, native_enrollment,
        bindings_by_actor, role_receipts_by_actor, controller_receipts_by_actor, api_event_ids_by_actor,
        seeded_initial_conditions_by_actor, end_receipts,
        first_capture_reference_bracket, release_reference_bracket,
        retained_failures=()):
    """Return complete PENDING candidates; never independently approve hashes.

    Role/seed/end arguments are original ``(bytes, raw_SHA256)`` pairs. Role
    canonical digests are checked by the unchanged material/controller validator.
    Seed timing additionally binds the actual source epoch, capture and START.
    Benign rosters are derived from actual source IDs/SIDs; their hashes remain
    pending review. API source facts outside supplied client joins are retained
    as unknown and prevent q0 assignment to an incompletely attributed SID.
    ``None`` source providers mean an explicitly missing family, not an empty
    benign stream. Detached dicts cannot replace actual verified providers.
    """
    API, native = oracle.providers()
    need(api_batch is None or type(api_batch) is API.VerifiedAPIBatchV3, "genuine_full_API_batch_required")
    need(native_series is None or type(native_series) is native.VerifiedNativeV3Series, "genuine_full_native_series_required")
    need(type(bindings_by_actor) is dict and set(bindings_by_actor) == set(role_receipts_by_actor) == set(controller_receipts_by_actor),
         "exact_material_and_role_actor_inventory_required")
    contract.bracket(first_capture_reference_bracket); contract.bracket(release_reference_bracket)
    api_record = None if api_batch is None else api_batch.authorized_record()
    native_record = None if native_series is None else native_series.authorized_record()
    native_clock = None
    if native_series is not None:
        need(type(native_enrollment) is native.NativeV3Enrollment, "genuine_native_enrollment_required")
        enrolled = native_enrollment.authorized_record()
        profile = enrolled["profile"]
        checked = native.verify_enrollment(profile, expected_profile_sha256=native_record["profile_sha256"])
        need(checked.authorized_record()["profile"] == profile, "native_enrollment_series_profile_mismatch")
        native_clock = profile["native_delegated_admission_v3"]["reference_clock_id"]
    else:
        need(native_enrollment is None, "enrollment_without_native_series_refused")
    roles, role_pins, kept_roles = {}, {}, []
    for actor, binding in sorted(bindings_by_actor.items()):
        need(binding["actor_id"] == actor, "actor_binding_key_mismatch")
        value, raw_pin = _read(role_receipts_by_actor[actor]); canonical_pin = sha(plan.canonical(value))
        _, controller_pin = _read(controller_receipts_by_actor[actor])
        need(value['actual_controller_receipt_sha256'] == controller_pin, 'actual_controller_receipt_changed')
        roles[actor] = oracle.reviewed_role(value, expected_sha256=canonical_pin, binding=binding)
        role_pins[actor] = canonical_pin
        kept_roles.append({**receipt(value), "original_raw_sha256": raw_pin})
    need(set(api_event_ids_by_actor) <= set(bindings_by_actor), "joined_API_actor_missing_material_or_role")
    API_events = {} if api_record is None else {e["fact"]["event_id"]:e for e in api_record["events"]}
    assigned = set(); native_assigned = set()
    roster_payloads, candidates, links, issues, kept_seeds = [], [], [], [], []
    def benign_roster(actor, events, *, API_family):
        if not events: return None
        entities = {}
        for event in events:
            ep = api_record["source_epoch"] if API_family else event["source_epoch"]
            e = _entity(event, ep, api_record["reference_clock_id"] if API_family else native_clock, API=API_family)
            entities[canonical(e)] = e
        value = {"kind":"pending_complete_actual_benign_scope_roster_v4", "actor_id":actor,
            "component_id":bindings_by_actor[actor]["component_id"], "entities":[entities[k] for k in sorted(entities)],
            "source_event_ids":sorted(e["fact"]["event_id"] for e in events),
            "actual_material_receipt_sha256":bindings_by_actor[actor]["public_receipt_raw_sha256"],
            "actual_controller_receipt_sha256":_read(role_receipts_by_actor[actor])[0]["actual_controller_receipt_sha256"],
            "authority_verified_here":False, "benign_role_or_GT_approved_here":False}
        wrapped = receipt(value); roster_payloads.append(wrapped); return wrapped["sha256_raw"]
    for actor, event_ids in sorted(api_event_ids_by_actor.items()):
        need(type(event_ids) is list and len(event_ids) == len(set(event_ids)), "unique_actual_API_join_required")
        need(not assigned.intersection(event_ids), "one_API_source_event_cannot_be_attributed_to_two_actors")
        assigned.update(event_ids)
        if api_record is None:
            issues.append({"actor_id":actor,"reason":"API_family_missing", "unmatched_client_event_ids":list(event_ids)}); continue
        need(set(event_ids) <= set(API_events), "joined_API_source_event_missing")
        selected = [API_events[i] for i in event_ids]
        roster_pin = None
        if roles[actor] == "benign":
            sids = {e["actual_claim"]["server_session_id"] for e in selected}
            actual_ids = {e["fact"]["event_id"] for e in API_events.values() if e["actual_claim"]["server_session_id"] in sids}
            if actual_ids == set(event_ids): roster_pin = benign_roster(actor, selected, API_family=True)
            else: issues.append({"actor_id":actor,"reason":"benign_SID_contains_unmatched_source_activity",
                "unmatched_source_event_ids":sorted(actual_ids-set(event_ids))})
        result = oracle.API_candidates(api_batch, matched_event_ids=event_ids, binding=bindings_by_actor[actor],
            role_review=_read(role_receipts_by_actor[actor])[0], role_review_sha256=role_pins[actor], complete_roster_sha256=roster_pin)
        candidates.extend(result["receipts"])
    if native_record is not None:
        for actor, binding in sorted(bindings_by_actor.items()):
            if binding.get("native_certificate_sha256") is None: continue
            matching = oracle.native_candidates(native_series, binding=binding,
                role_review=_read(role_receipts_by_actor[actor])[0], role_review_sha256=role_pins[actor], reference_clock_id=native_clock)
            linkages = matching["actual_lineage_projection_receipts"]
            child_keys = {canonical(e["entity"]) for e in linkages}
            selected = [e for e in native_record["events"] if e["record_type"] == "activity" and
                (e["entity"]["asset_id"] == "DMZ" and e["origin_attribution"].get("origin_peer_certificate_sha256") == binding["native_certificate_sha256"] or
                 e["entity"]["asset_id"] == "INTERNAL" and canonical(e["entity"]) in child_keys)]
            selected_ids = {e['event_id'] for e in selected}
            need(not native_assigned.intersection(selected_ids), 'native_original_actor_materials_overlap')
            native_assigned.update(selected_ids)
            roster_pin = benign_roster(actor, selected, API_family=False) if roles[actor] == "benign" else None
            seed_pin = None
            if actor in seeded_initial_conditions_by_actor:
                from prospective_development_v4 import validate_seeded_initial_condition, MATERIAL_FIELDS
                seed, seed_pin = _read(seeded_initial_conditions_by_actor[actor])
                kept_seeds.append({'raw_json':seeded_initial_conditions_by_actor[actor][0].decode(), 'sha256_raw':seed_pin})
                try:
                    validate_seeded_initial_condition(seed, binding={k:binding[k] for k in MATERIAL_FIELDS},
                        source_epoch=native_record["source_epochs"]["DMZ"], reference_clock_id=native_clock,
                        first_capture_bracket=first_capture_reference_bracket, client_release_bracket=release_reference_bracket)
                except ValueError as exc:
                    issues.append({"actor_id":actor,"reason":"seed_not_valid_for_actual_capture_START", "detail":str(exc),"seed_sha256_raw":seed_pin})
                    seed_pin = None
            result = oracle.native_candidates(native_series, binding=binding,
                role_review=_read(role_receipts_by_actor[actor])[0], role_review_sha256=role_pins[actor],
                reference_clock_id=native_clock, complete_roster_sha256=roster_pin, seeded_foothold_sha256=seed_pin)
            candidates.extend(result["receipts"]); links.extend(receipt(e) for e in result["actual_lineage_projection_receipts"])
    kept_ends = []; end_entities = set()
    for item in end_receipts:
        value, digest = _read(item)
        need(set(value) == {"kind","entity","reason","occurrence_bracket","basis_receipt_sha256","clock_receipt_sha256"}
             and value["kind"] == "independent_exact_entity_end_or_horizon_v4" and value["reason"] in normalizer.END_REASONS,
             "closed_actual_end_or_declared_horizon_required")
        need(type(value['entity']) is dict and set(value['entity']) == contract.ENTITY_FIELDS,
             'exact_entity_end_scope_required')
        key=canonical(value['entity'])
        need(key not in end_entities, 'duplicate_exact_entity_end_refused');end_entities.add(key)
        contract.bracket(value["occurrence_bracket"])
        for key in ("basis_receipt_sha256","clock_receipt_sha256"): plan.pin(value[key])
        kept_ends.append({"raw_json":item[0].decode(),"sha256_raw":digest})
    receipts = [receipt(v) for v in candidates]
    pairs = [(r["raw_json"].encode(),r["sha256_raw"]) for r in receipts]
    inventory = normalizer.candidate_inventory_sha256(pairs) if pairs else sha(canonical([]))
    entities={}
    if api_record is not None:
        for event in API_events.values():
            value=_entity(event,api_record['source_epoch'],api_record['reference_clock_id'],API=True)
            entities[canonical(value)]=value
    if native_record is not None:
        for event in native_record['events']:
            if event['record_type']=='activity':
                value=_entity(event,event['source_epoch'],native_clock)
                entities[canonical(value)]=value
    candidate_entities={canonical(v['entity']) for v in candidates}
    return {"kind":KIND,"schema_version":4,"oracle_receipts":receipts,"role_receipts":kept_roles,
        "benign_roster_receipts":roster_payloads,"lineage_receipts":links,"seed_receipts":kept_seeds,"end_receipts":kept_ends,
        "candidate_inventory_sha256":inventory,"candidate_count":len(receipts),
        "original_source_entities":[entities[k] for k in sorted(entities)],
        "missing_candidate_end_or_horizon_entities":[entities[k] for k in sorted(candidate_entities-end_entities)],
        "unlabelled_original_entities":[entities[k] for k in sorted(set(entities)-candidate_entities)],
        "source_event_counts":{"API":len(API_events),"native":0 if native_record is None else len(native_record["events"])},
        "unmatched_API_source_event_ids":sorted(set(API_events)-assigned),"unknown_or_incomplete":issues,
        "unmatched_native_activity_event_ids":[] if native_record is None else sorted(
            {e['event_id'] for e in native_record['events'] if e['record_type']=='activity'}-native_assigned),
        "retained_failures":copy.deepcopy(list(retained_failures)),"phase_entries_approved":False,
        "source_or_root_authority_authenticated_here":False,"model_fits":0,"formal_training_promotion":False}
