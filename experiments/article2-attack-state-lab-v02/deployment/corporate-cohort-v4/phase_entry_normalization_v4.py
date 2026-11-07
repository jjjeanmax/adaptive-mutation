"""Offline normalization of independently reviewed oracle outcomes into phase ENTRY.

The frozen target is attained and persisting within ONE exact entity/episode,
not the current operation type. This helper neither authenticates root review
nor converts source permissions, client requests or model outputs into truth.
Original oracle brackets and receipts are retained; detector times are untouched.
"""
from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
POLICY_ID = "exact-scope-cumulative-attainment-until-reviewed-end-v4"
SOURCE_PROTOCOL_SHA256 = "348d200a60352ff4c53de1ab33fe02efd459527d40a9a95a0372e7e5b1bc65bd"
PINS = {
    "execution_contract_v4.py": "370fdd7b34e15431d7af594b1bcec8eb20b3b99d584aca3a7cb15c27b9f485d8",
    "execution_contract_v4b.py": "fec7033f3959fec3b83c979cdb19a4718d7c97ad7782bc3050a9a73957d2a8d6",
}
END_REASONS = frozenset(("actual_effective_close", "server_enforced_expiry", "old_SID_retirement", "declared_observation_horizon"))
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ALLOWED = {"DMZ.API": frozenset(("q0", "q1", "q2")), "DMZ": frozenset(("q0", "q3")), "INTERNAL": frozenset(("q0", "q4", "q5"))}


def _need(value, reason):
    if not value:
        raise ValueError(reason)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _provider():
    for name, digest in PINS.items():
        _need(_sha((HERE/name).read_bytes()) == digest, "frozen_oracle_contract_changed")
    _need(_sha((LAB/"config/enterprise_source_window_v3_draft.json").read_bytes()) == SOURCE_PROTOCOL_SHA256,
          "attained_persistence_protocol_changed")
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    contract = importlib.import_module("execution_contract_v4b")
    _need(Path(contract.__file__).resolve() == HERE/"execution_contract_v4b.py", "wrong_oracle_contract_module")
    return contract


def _key(entity):
    return _canonical(entity).decode()


def _read_pinned(pair, contract):
    _need(type(pair) in (tuple, list) and len(pair) == 2, "original_raw_and_expected_hash_required")
    raw, digest = pair
    _need(type(raw) is bytes and type(digest) is str and _HEX.fullmatch(digest) and _sha(raw) == digest,
          "original_receipt_bytes_changed")
    return contract.plan.strict(raw), digest


def candidate_inventory_sha256(oracle_receipts):
    """Digest only; completeness/root reservation must be established externally."""
    digests = []
    for raw, digest in oracle_receipts:
        _need(type(raw) is bytes and type(digest) is str and _HEX.fullmatch(digest) and _sha(raw) == digest,
              "original_receipt_bytes_changed")
        digests.append(digest)
    _need(len(digests) == len(set(digests)), "duplicate_original_oracle_receipt")
    return _sha(_canonical({"kind": "original_oracle_candidate_raw_inventory_v4", "receipt_sha256": sorted(digests)}))


def normalize_phase_entries(oracle_receipts, *, end_receipts, independently_reviewed_receipt_hashes,
                            expected_candidate_inventory_sha256):
    """Consume (original bytes, raw SHA256) pairs and the EXTERNAL review inventory.

    An end receipt is root-reviewed metadata with exactly kind/entity/reason/
    occurrence_bracket/basis_receipt_sha256/clock_receipt_sha256. It declares an
    independently reviewed end, or an observation horizon explicitly NOT called
    a real session close. Its raw hash and both basis hashes must be approved.
    No cross-entity phase transfer or temporal interpolation occurs here.
    """
    contract = _provider()
    oracle_receipts = list(oracle_receipts)
    _need(type(expected_candidate_inventory_sha256) is str and _HEX.fullmatch(expected_candidate_inventory_sha256)
          and candidate_inventory_sha256(oracle_receipts) == expected_candidate_inventory_sha256,
          "externally_reserved_complete_candidate_inventory_changed")
    approved = independently_reviewed_receipt_hashes
    _need(type(approved) is frozenset and all(type(x) is str and _HEX.fullmatch(x) for x in approved),
          "external_root_review_inventory_required")
    groups, unknown, seen = {}, [], set()
    for pair in oracle_receipts:
        value, digest = _read_pinned(pair, contract)
        _need(digest not in seen, "duplicate_original_oracle_receipt")
        seen.add(digest)
        projected = contract.reviewed_phase_entry(pair[0], expected_sha256=digest,
                                                independently_reviewed_receipt_hashes=approved)
        group = groups.setdefault(_key(value["entity"]), {"entity": value["entity"], "candidates": [], "pending_review": []})
        if projected["entry"] is None:
            pending = {"oracle_receipt_sha256": digest, "reason": projected["reason"]}
            unknown.append(pending)
            group["pending_review"].append(pending)
            continue
        entry = projected["entry"]
        _need(entry["state"] in _ALLOWED[entry["entity"]["source_asset"]], "phase_outside_exact_source_scope")
        group["candidates"].append(entry)
    ends = {}
    for pair in end_receipts:
        value, digest = _read_pinned(pair, contract)
        _need(set(value) == {"kind", "entity", "reason", "occurrence_bracket", "basis_receipt_sha256", "clock_receipt_sha256"}
              and value["kind"] == "independent_exact_entity_end_or_horizon_v4"
              and type(value["entity"]) is dict and set(value["entity"]) == contract.ENTITY_FIELDS
              and value["reason"] in END_REASONS, "closed_exact_entity_end_or_horizon_required")
        contract.bracket(value["occurrence_bracket"])
        for field in ("basis_receipt_sha256", "clock_receipt_sha256"):
            _need(type(value[field]) is str and _HEX.fullmatch(value[field]), "end_basis_pin_required")
        key = _key(value["entity"])
        _need(key not in ends, "ambiguous_multiple_ends_require_prior_root_resolution")
        ends[key] = {**value, "raw_sha256": digest, "reviewed":
                     all(x in approved for x in (digest, value["basis_receipt_sha256"], value["clock_receipt_sha256"]))}
    result = []
    for key, group in sorted(groups.items()):
        rows = sorted(group["candidates"], key=lambda e: (e["entry_bracket"][0], int(e["state"][1]), e["oracle_receipt_sha256"]))
        actors = {(e["component_id"], e["actor_id"]) for e in rows}
        _need(len(actors) <= 1, "one_exact_entity_cannot_be_renamed_into_actors_or_components")
        states = {e["state"] for e in rows}
        end = ends.get(key)
        reason = ("mixed_benign_progression_scope_requires_separate_reviewed_role_transition_policy" if "q0" in states and len(states) > 1
                  else "phase_change_review_incomplete_no_exact_phase_label" if group["pending_review"]
                  else "exact_end_or_horizon_not_independently_reviewed" if end is None or not end["reviewed"] else None)
        entries, continuity, lower = [], [], []
        highest = -1
        if reason is None:
            for entry in rows:
                rank = int(entry["state"][1])
                if rank > highest:
                    entries.append(entry)
                    highest = rank
                elif rank == highest:
                    continuity.append(entry["oracle_receipt_sha256"])
                else:
                    lower.append(entry["oracle_receipt_sha256"])
        result.append({"entity": group["entity"], "status": "unknown" if reason else "reviewed_entries_available",
                       "reason": reason, "entries": entries, "continuity_receipt_sha256": continuity,
                       "lower_phase_operation_after_attainment_receipt_sha256": lower,
                       "pending_phase_change_review": group["pending_review"],
                       "all_candidate_receipt_sha256": [e["oracle_receipt_sha256"] for e in rows],
                       "exclusive_end_or_horizon": end})
    return {"kind": "offline_reviewed_attained_phase_entries_v4", "policy_id": POLICY_ID,
            "candidate_inventory_sha256": expected_candidate_inventory_sha256,
            "source_protocol_raw_sha256": SOURCE_PROTOCOL_SHA256, "entities": result,
            "unreviewed_or_incomplete_candidates": unknown, "authority_verified_by_this_helper": False,
            "detector_timestamps_or_features_modified": False, "statistical_independence_attested": False}


def project_normalized_tick(group, *, decision_bracket):
    """Apply the unchanged conservative phase-time rule to one normalized entity."""
    contract = _provider()
    if group["status"] != "reviewed_entries_available":
        return {"state": "unknown", "reason": group["reason"], "detector_features_or_predictions_modified": False}
    return contract.project_tick(group["entries"], entity=group["entity"], decision_bracket=decision_bracket,
                                 exclusive_end_bracket=group["exclusive_end_or_horizon"]["occurrence_bracket"])
