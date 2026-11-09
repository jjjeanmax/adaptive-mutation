"""Protected, source-only J opportunity quality for causal consumers.

The unchanged genuine source verifier runs before this capability is minted.
Missing opportunities do not assert absence, q0, a phase, or an actor identity.
Every assessment is as-of the requested scheduled decision, never retrospectively
filled from a later cumulative prefix. No fitted coefficients or features change.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_TOKEN = object()


def need(value, reason):
    if not value:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def epoch(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0,
         "finite_nonnegative_source_quality_time_required")
    return float(value)


def _read(directory, name, inventory=None):
    path = directory / name
    need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(directory)
         and 0 < path.stat().st_size <= 4*1024*1024, "bounded_original_J_metadata_required")
    raw = path.read_bytes()
    if inventory is not None:
        need(name in inventory and inventory[name] == {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
             "original_J_metadata_changed_after_genuine_outer_verification")
    return json.loads(raw)


class VerifiedSourceOpportunityQualityV4j:
    """A full original J collection and its sealed observation-quality facts."""
    __slots__ = ("_raw", "_batch", "_authority")

    def __init__(self, record, batch, *, _authority=None):
        need(_authority is _TOKEN, "actual_J_outer_verification_factory_required")
        object.__setattr__(self, "_raw", canonical(record))
        object.__setattr__(self, "_batch", batch)
        object.__setattr__(self, "_authority", _TOKEN)

    def __setattr__(self, name, value):
        raise AttributeError("sealed J source quality is immutable")

    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == MODULE_SHA,
             "source_quality_authority_or_implementation_changed")
        self._batch.authorized_record()
        return json.loads(self._raw)

    def batch(self):
        self.record()
        return self._batch

    def matches(self, identity):
        value = self.record()
        return (identity.get("source_family") == "native_delegated"
                and all(identity.get(k) == value["run"][k] for k in
                        ("run_id", "reference_clock_id", "run_origin_epoch"))
                and identity.get("session_source_epoch") in value["source_epochs"])

    def assess(self, identity, decision_epoch):
        """A callback at exactly a tick is unavailable until the next tick."""
        t = epoch(decision_epoch)
        value = self.record()
        if not self.matches(identity):
            return {"applies": False, "eligible": True, "reason": None,
                    "source_family": identity.get("source_family"), "decision_epoch": t}
        available = [p for p in value["actual_pairs"] if p["available_epoch"] < t]
        last = available[-1] if available else None
        expected = [i for i in range(21) if value["nominal_handoff_deadlines_epoch"][i] < t]
        expected_slot = max(expected, default=-1)
        last_slot = -1 if last is None or last["planned_slot_index"] is None else last["planned_slot_index"]
        missing = last is None or last_slot < expected_slot
        return {"applies": True, "eligible": not missing,
                "reason": "J_source_opportunity_unobserved_as_of_decision" if missing else None,
                "decision_epoch": t, "latest_actual_query_index": None if last is None else last["actual_query_index"],
                "latest_observed_planned_slot": last_slot, "latest_due_handoff_slot": expected_slot,
                "latest_prefix_available_epoch": None if last is None else last["available_epoch"],
                "latest_prefix_availability_age_s": None if last is None else t-last["available_epoch"],
                "oldest_asset_first_receipt_age_s": None if last is None else t-min(last["first_receipts_epoch"].values()),
                "latest_prefix_late_worker_start_by_asset": None if last is None else last["late_worker_start_by_asset"],
                "missing_is_q0": False, "later_prefix_backfills_this_decision": False,
                "quality_contract_sha256": value["quality_contract_sha256"]}

    def breaks_between(self, identity, previous_epoch, decision_epoch):
        """Only public gaps known by the current decision can break memory."""
        end = epoch(decision_epoch)
        start = epoch(previous_epoch)
        need(start < end, "strictly_advancing_source_quality_decisions_required")
        if not self.matches(identity):
            return []
        return [b for b in self.record()["memory_break_events"]
                if start <= b["known_at_epoch"] < end]


def verify_source_quality(directory, *, verification_pins, expected_outer_module_sha256):
    """Run full J verifier once; partial terminal horizons cannot enter here."""
    directory = Path(directory).resolve(strict=True)
    outer = importlib.import_module("native_development_collection_v4j")
    path = HERE / "native_development_collection_v4j.py"
    need(Path(outer.__file__).resolve() == path
         and hashlib.sha256(path.read_bytes()).hexdigest() == expected_outer_module_sha256,
         "externally_reserved_exact_J_outer_verifier_required")
    batch = outer.verify_native_development_collection_v4j(directory, **verification_pins)
    batch.authorized_record()
    inventory = _read(directory, "sealed-artifact-inventory.json")
    need(hashlib.sha256(canonical(inventory)).hexdigest() == verification_pins["expected_artifact_inventory_sha256"],
         "externally_pinned_J_original_metadata_inventory_required")
    account = _read(directory, "attempt-accounting.json", inventory)
    schedule = _read(directory, "active-schedule.json", inventory)
    writer = _read(directory, "retention-writer-exit.json", inventory)
    profile = _read(directory, "series/profile.json", inventory)["native_delegated_admission_v3"]
    query_count = account["actual_query_count_per_asset"]
    need(type(query_count) is int and 3 <= query_count <= 22, "genuinely_verified_dense_query_count_required")
    publication = {e["query_index"]: epoch(e["reference_epoch"]) for e in writer["events"]
                   if e["kind"] == "retention_completed"}
    pairs = []
    for q in range(query_count):
        attempts = [a for a in account["attempts"] if a["query_index"] == q]
        need(len(attempts) == 2 and {a["asset_id"] for a in attempts} == {"DMZ", "INTERNAL"}
             and len({a["active_index"] for a in attempts}) == 1,
             "actual_pair_and_original_opportunity_binding_required")
        floor = max([epoch(a["full_pair_finished_reference_epoch"]) for a in attempts] + [publication[q]])
        if q == query_count-1:
            floor = max(floor, epoch(account["retention_drain_finished_reference_epoch"]))
        retained = _read(directory, f"pair-{q:03d}-retention.json", inventory)
        snapshot = retained["opportunities_snapshot"]
        need(type(snapshot) is list and len(snapshot) <= 21
             and retained["opportunities_snapshot_sha256"] == hashlib.sha256(canonical(snapshot)).hexdigest(),
             "original_durably_retained_per_pair_quality_snapshot_required")
        pairs.append({"actual_query_index": q, "planned_slot_index": attempts[0]["active_index"],
                      "available_epoch": floor,
                      "opportunities_snapshot": snapshot,
                      "opportunities_snapshot_sha256": retained["opportunities_snapshot_sha256"],
                      "late_worker_start_by_asset": {a["asset_id"]: a.get("late_worker_start", False) for a in attempts},
                      "first_receipts_epoch": {a["asset_id"]: epoch(a["receipt_epoch"]) for a in attempts}})
    before, after = epoch(schedule["reference_anchor_before_epoch"]), epoch(schedule["reference_anchor_epoch"])
    anchor = schedule["monotonic_anchor_seconds"]
    need(type(anchor) in (int, float) and math.isfinite(anchor) and before <= after,
         "original_reference_monotonic_anchor_bracket_required")
    deadlines = [after+(2*(i+1)+.25 if i < 20 else 40+3.5) for i in range(21)]
    breaks = []
    observed_skips = set()
    for pair in pairs:
        for row in pair["opportunities_snapshot"]:
            slot = row["planned_slot_index"]
            if row["status"] == "skipped_expired_opportunity" and slot not in observed_skips:
                observed_skips.add(slot)
                # The final global ledger never leaks into an earlier prefix.
                # Only this original FIFO-durable frozen snapshot exposes the
                # skip to the retrospective consumer, at its actual floor.
                breaks.append({"kind": "missed_nominal_source_opportunity", "planned_slot_index": slot,
                               "known_at_epoch": pair["available_epoch"],
                               "original_snapshot_sha256": pair["opportunities_snapshot_sha256"],
                               "derived_control_clock_bracket": False})
    for pair in pairs[1:]:
        slot = pair["planned_slot_index"]
        if pair["available_epoch"] > deadlines[slot]:
            breaks.append({"kind": "late_original_prefix_recovered", "planned_slot_index": slot,
                           "known_at_epoch": pair["available_epoch"], "derived_control_clock_bracket": False})
    run = {k: profile[k] for k in ("run_id", "reference_clock_id", "run_origin_epoch")}
    sources = [{k: source[k] for k in ("asset_id", "boot_id", "producer_id")}
               for _, source in sorted(profile["sources"].items())]
    contract = {"version": "J_causal_opportunity_quality_v1", "nominal_seconds": 2.,
                "callback_at_tick_unavailable": True, "missing_is_q0": False,
                "new_quality_policy_not_old_V4_semantics": True}
    record = {"kind": "verified_native_J_opportunity_quality_v1", "module_sha256": MODULE_SHA,
              "outer_module_sha256": expected_outer_module_sha256, "verification_pins": dict(verification_pins),
              "run": run, "source_epochs": sources, "actual_pairs": pairs,
              "nominal_handoff_deadlines_epoch": deadlines,
              "memory_break_events": sorted(breaks, key=lambda b: (b["known_at_epoch"], b["planned_slot_index"])),
              "quality_contract": contract, "quality_contract_sha256": hashlib.sha256(canonical(contract)).hexdigest(),
              "source_quality_record": _read(directory, "source-quality.json", inventory),
              "source_quality_record_is_final_accounting_ONLY": True,
              "skip_visibility_uses_only_original_durable_pair_snapshots": True,
              "inference_mode": "retrospective_original_receipt_and_FIFO_availability",
              "live_consumer_delivery_or_admission_latency_measured": False,
              "source_evidence_or_GT_or_training_minima_rewritten": False,
              "formal_capture_authorized": False}
    return VerifiedSourceOpportunityQualityV4j(record, batch, _authority=_TOKEN)
