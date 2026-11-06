"""Arithmetic audit of ONE caller-completed V3 POLICY candidate.

This is not a selector, fitted policy, admitted roster or source/GT validator.
Roles, completeness, components, bounds, gates and final calibrated scores are
external assertions. Hashing them cannot attest them. Old r08b artifacts are
neither accepted nor changed. No data files, private evidence or models open.

The two empirical ceilings are distinct: known-q0 windows and independently
confirmed full benign sessions. Empty/refused sessions stay in the supplied
session denominator; that does not establish healthy observation or adequate
coverage. Session-tick/exposure validation remains outside this arithmetic.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path

import decision_contract_v3 as decisions

KIND = "authority_free_single_policy_budget_arithmetic_v3"
SESSION_FIELDS = ("run_id", "reference_clock_id", "run_origin_epoch", "source_family",
    "source_asset_id", "source_boot_id", "source_producer_id", "public_entity_id",
    "server_session_id", "target_scope_id")
ROSTER_FIELDS = frozenset({"session_key", "observation_start_epoch", "observation_end_epoch",
    "declared_role", "declared_component_id", "source_status_codes"})
ITEM_FIELDS = frozenset({"item_id", "session_key", "decision_epoch", "ground_truth",
    "declared_component_id", "probabilities", "applicability_gates_satisfied",
    "completed_decision", "reason_codes"})
BENIGN = "confirmed_full_benign"
ROLES = frozenset({BENIGN, "not_confirmed_full_benign", "unknown"})
MAX_ITEMS = 100000
MAX_SESSIONS = 100000
CONTRACT_SHA256 = "21449212ef3b474136fd8bd2c1c82481b95cb473c4e2b75b343cabad13d064ba"


class BudgetArithmeticError(ValueError):
    def __init__(self, reason):self.reason = reason;super().__init__(reason)


def _need(value, reason):
    if not value:raise BudgetArithmeticError(reason)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def _sha(value):return hashlib.sha256(_canonical(value)).hexdigest()


def _closed(value, fields, reason):
    _need(type(value) is dict and all(type(k) is str for k in value) and set(value) == fields, reason)


def _text(value, reason):
    _need(type(value) is str and 0 < len(value) <= 256, reason)
    return value


def _epoch(value):
    _need(type(value) in (int, float) and 0 <= value <= 1e12 and math.isfinite(value),
          "bounded_finite_builtin_epoch_required")
    return float(value)


def _codes(value):
    _need(type(value) is list and len(value) <= 64, "bounded_reason_code_list_required")
    checked = [_text(v, "bounded_reason_code_required") for v in value]
    _need(len(checked) == len(set(checked)), "duplicate_reason_codes_for_one_item_or_session")
    return checked


def _key(value):
    _closed(value, frozenset(SESSION_FIELDS), "exact_ten_field_public_session_key_required")
    result = tuple(_epoch(value[name]) if name == "run_origin_epoch" else
                   _text(value[name], "bounded_public_session_identifier_required") for name in SESSION_FIELDS)
    _need(value["source_family"] in {"api", "native", "native_delegated"}, "explicit_V3_source_family_required")
    return result


def _unknown_completed(value):
    _closed(value, frozenset({"accepted", "predicted_state", "attack_detected"}),
            "closed_completed_decision_required_when_distribution_unavailable")
    _need(value["accepted"] is False and value["predicted_state"] is None and
          value["attack_detected"] is False, "unavailable_probability_must_remain_unknown_without_alert")


def _cap(numerator, denominator, *, usable=True):
    # Exact integer comparison to 1/20, with no epsilon or rounded-ratio test.
    available = bool(usable and denominator)
    return {"maximum": .05, "numerator": numerator, "denominator": denominator,
        "empirical_fraction": numerator/denominator if denominator else None,
        "arithmetically_available": available,
        "satisfied": 20*numerator <= denominator if available else None,
        "comparison": "20*numerator<=denominator; no tolerance",
        "independent_role_or_denominator_validity_verified": False}


@dataclass(frozen=True)
class PolicyBudgetArithmeticV3:
    """Detached arithmetic report, publicly constructible and never authority."""
    _encoded: bytes

    def to_dict(self):return json.loads(self._encoded)


def assess_completed_policy_candidate(items, session_roster, thresholds, *, partition,
                                      declared_roster_complete):
    """Audit one supplied candidate; never search or choose its thresholds.

    `items` includes generated nonempty classifier windows even with missing
    scores, failed gates or unknown GT. No-output ticks belong to a separate
    registered-tick accounting, not invented q0 windows. A None session key is
    explicitly unresolved, requires refusal, and still enters known-window
    denominators. Every resolved item must match one supplied roster key and
    its half-open observation bounds. A roster's role asserts a FULL session,
    not q0 inferred from its observed windows. None of these assertions is
    independently verified by this function.
    """
    _need(partition == "policy" and type(partition) is str, "declared_POLICY_partition_only")
    _need(type(declared_roster_complete) is bool, "explicit_unverified_roster_completeness_required")
    _need(type(items) is list and len(items) <= MAX_ITEMS, "bounded_completed_item_list_required")
    _need(type(session_roster) is list and len(session_roster) <= MAX_SESSIONS,
          "bounded_external_session_roster_required")
    _need(Path(decisions.__file__).resolve() == Path(__file__).resolve().with_name("decision_contract_v3.py")
          and hashlib.sha256(Path(decisions.__file__).read_bytes()).hexdigest() == CONTRACT_SHA256,
          "reviewed_primary_decision_arithmetic_contract_changed")
    decisions.validate_primary_thresholds(thresholds)
    roster, session_stats = {}, {}
    for supplied in session_roster:
        _closed(supplied, ROSTER_FIELDS, "closed_external_session_roster_entry_required")
        key = _key(supplied["session_key"])
        _need(key not in roster, "duplicate_full_public_session_key_in_roster")
        start, end = (_epoch(supplied[k]) for k in ("observation_start_epoch", "observation_end_epoch"))
        _need(key[2] <= start < end, "positive_observation_interval_within_run_required")
        _need(type(supplied["declared_role"]) is str and supplied["declared_role"] in ROLES,
              "explicit_full_session_role_or_unknown_required")
        _text(supplied["declared_component_id"], "external_component_identifier_required")
        _codes(supplied["source_status_codes"])
        roster[key] = supplied
        session_stats[key] = {"session_key": dict(supplied["session_key"]),
            "declared_role": supplied["declared_role"], "declared_component_id": supplied["declared_component_id"],
            "observation_start_epoch": start, "observation_end_epoch": end,
            "source_status_codes": list(supplied["source_status_codes"]),
            "generated_items": 0, "accepted_items": 0, "operational_alerts": 0,
            "accepted_active_items": 0, "missing_distribution_items": 0, "unknown_GT_items": 0}
    seen_ids, seen_decisions = set(), set()
    counts = Counter();reasons = Counter();known_groups, accepted_groups = set(), set()
    per_state = {str(q): {"known_windows": 0, "accepted": 0, "correct": 0,
                          "declared_component_ids": set()} for q in range(6)}
    for item in items:
        _closed(item, ITEM_FIELDS, "closed_completed_POLICY_item_required")
        item_id = _text(item["item_id"], "bounded_item_identifier_required")
        _need(item_id not in seen_ids, "duplicate_completed_item_identifier")
        seen_ids.add(item_id)
        timestamp = _epoch(item["decision_epoch"])
        component = _text(item["declared_component_id"], "external_component_identifier_required")
        truth = item["ground_truth"]
        _need(truth is None or type(truth) is int and 0 <= truth < 6, "integer_q0_q5_or_unknown_GT_required")
        gates = item["applicability_gates_satisfied"]
        _need(type(gates) is bool, "explicit_unverified_nonnumeric_gate_boolean_required")
        reasons.update(_codes(item["reason_codes"]))
        key = None if item["session_key"] is None else _key(item["session_key"])
        if key is None:
            _need(not gates, "unresolved_public_session_cannot_assert_full_applicability")
            counts["unresolved_session_items"] += 1
        else:
            _need(key in roster, "resolved_item_missing_from_supplied_session_roster")
            session = roster[key];stats = session_stats[key]
            _need(session["observation_start_epoch"] <= timestamp < session["observation_end_epoch"],
                  "decision_anchor_outside_registered_half_open_session_observation")
            _need(component == session["declared_component_id"], "item_and_session_component_assertions_conflict")
            _need((key, timestamp) not in seen_decisions, "duplicate_session_decision_anchor_under_renamed_item")
            seen_decisions.add((key, timestamp))
            _need(not (session["declared_role"] == BENIGN and truth is not None and truth > 0),
                  "hard_active_window_GT_conflicts_with_declared_full_benign_role")
            stats["generated_items"] += 1
            stats["unknown_GT_items"] += int(truth is None)
        probabilities = item["probabilities"]
        if probabilities is None:
            _unknown_completed(item["completed_decision"])
            counts["missing_distribution_items"] += 1
            if key is not None:session_stats[key]["missing_distribution_items"] += 1
        else:
            decisions.validate_completed_decision(probabilities, thresholds,
                applicability_gates_satisfied=gates, completed_decision=item["completed_decision"])
        completed = item["completed_decision"]
        accepted, alert = completed["accepted"], completed["attack_detected"]
        active = bool(accepted and completed["predicted_state"] > 0)
        _need(alert == active, "primary_alert_and_accepted_active_invariant_failed")
        counts["generated_items"] += 1;counts["accepted_items"] += int(accepted)
        counts["operational_alerts"] += int(alert);counts["accepted_active_items"] += int(active)
        counts["failed_declared_gate_items"] += int(not gates)
        if key is not None:
            for name, value in (("accepted_items", accepted), ("operational_alerts", alert), ("accepted_active_items", active)):
                session_stats[key][name] += int(value)
        if truth is None:
            counts["unknown_GT_items"] += 1
            continue
        counts["known_GT_windows"] += 1;counts["accepted_known_GT_windows"] += int(accepted)
        known_groups.add(component)
        if accepted:accepted_groups.add(component)
        wrong = bool(accepted and completed["predicted_state"] != truth)
        counts["accepted_known_GT_errors"] += int(wrong)
        counts["known_q0_windows"] += int(truth == 0)
        counts["known_q0_alerts"] += int(truth == 0 and alert)
        state = per_state[str(truth)]
        state["known_windows"] += 1;state["accepted"] += int(accepted)
        state["correct"] += int(accepted and completed["predicted_state"] == truth)
        state["declared_component_ids"].add(component)
    all_stats = list(session_stats.values())
    benign = [s for s in all_stats if s["declared_role"] == BENIGN]
    for state in per_state.values():
        state["declared_component_count"] = len(state.pop("declared_component_ids"))
    window_cap = _cap(counts["known_q0_alerts"], counts["known_q0_windows"])
    session_cap = _cap(sum(bool(s["operational_alerts"]) for s in benign), len(benign),
                       usable=declared_roster_complete)
    known, accepted_known = counts["known_GT_windows"], counts["accepted_known_GT_windows"]
    both_available = window_cap["arithmetically_available"] and session_cap["arithmetically_available"]
    summary = {name: counts[name] for name in ("generated_items", "known_GT_windows", "unknown_GT_items",
        "accepted_items", "accepted_known_GT_windows", "accepted_known_GT_errors", "operational_alerts",
        "accepted_active_items", "missing_distribution_items", "failed_declared_gate_items", "unresolved_session_items")}
    summary.update(known_window_coverage=accepted_known/known if known else None,
        empirical_selective_risk=counts["accepted_known_GT_errors"]/accepted_known if accepted_known else None,
        declared_known_GT_component_count=len(known_groups), declared_accepted_known_GT_component_count=len(accepted_groups),
        roster_sessions=len(all_stats), confirmed_full_benign_sessions=len(benign),
        unknown_role_sessions=sum(s["declared_role"] == "unknown" for s in all_stats),
        nonbenign_unconfirmed_role_sessions=sum(s["declared_role"] == "not_confirmed_full_benign" for s in all_stats),
        zero_observation_roster_sessions=sum(not s["generated_items"] for s in all_stats),
        zero_observation_benign_sessions=sum(not s["generated_items"] for s in benign),
        all_refusal_observed_benign_sessions=sum(bool(s["generated_items"]) and not s["accepted_items"] for s in benign),
        benign_sessions_with_any_accepted_item=sum(bool(s["accepted_items"]) for s in benign),
        benign_session_acceptance_coverage=sum(bool(s["accepted_items"]) for s in benign)/len(benign) if benign else None,
        accepted_active_equals_operational_alert=True)
    report = {"schema_version": 3, "kind": KIND, "declared_partition": partition,
        "scope": "one_caller_completed_candidate_arithmetic_only", "declared_roster_complete": declared_roster_complete,
        "input_digests": {"items_canonical_sha256": _sha(items), "roster_canonical_sha256": _sha(session_roster),
            "thresholds_canonical_sha256": _sha(thresholds)},
        "software": {"decision_contract_sha256": CONTRACT_SHA256,
            "assessor_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
        "declared_thresholds": dict(thresholds), "summary": summary, "per_state_window_support": per_state,
        "window_cap": window_cap, "full_benign_session_cap": session_cap,
        "both_empirical_caps_satisfied": bool(window_cap["satisfied"] and session_cap["satisfied"]) if both_available else None,
        "reason_code_item_counts": dict(sorted(reasons.items())), "session_accounting": all_stats,
        "limits": {"source_or_GT_or_full_session_role_verified": False, "roster_completeness_verified": False,
            "calibration_or_policy_availability_verified": False, "component_independence_verified": False,
            "registered_tick_or_exposure_completeness_verified": False,
            "healthy_observation_inferred_from_empty_or_refused_session": False,
            "coverage_support_or_selective_risk_constraints_selected_or_enforced": False,
            "thresholds_selected": False, "fitted_policy_produced": False, "operational_assignment_authorized": False,
            "population_or_corporate_false_alert_guarantee": False,
            "caps_alone_establish_eligible_policy": False, "historical_artifacts_modified": False}}
    return PolicyBudgetArithmeticV3(_canonical(report))
