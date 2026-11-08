"""Experimental, fail-closed connection of frozen S_t to lab03 actuation.

This is a technical admissibility gate, not a validated transfer of the six
activity classes. Every known class 0..5 is treated alike. The original PI and
Prule still select the action from public dependency evidence; they are not
state-only comparators. This module never changes frozen lab02 features.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import random

from adapter import MODEL_SHA256, METHOD_SHA256, WINDOW_S
from hypotheses import choose_action
from run_pilot import same_input_rule

CONTRACT_VERSION = "lab03-state-contract-v1"
GATE_VERSION = "lab03-experimental-admissibility-v1"
PRIMARY_VARIANT = "P0-matched"
EXPECTED_MASK = [1, 0, 0]
MAX_STATE_AGE_S = WINDOW_S
POLICIES = ("P0", "PI_gated", "Prule_gated")
PUBLIC_HTTP_FIELDS = (
    "event_id", "source", "occurred_s", "received_s", "target", "path",
    "method", "status", "bytes", "latency_ms", "resource_id",
    "endpoint_version", "binding_version", "access_path",
)


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def state_contract(estimate):
    """Whitelist a recorded frozen estimate; do not fabricate missing values."""
    if not isinstance(estimate, dict):
        return None
    mapping = {
        "variant": "variant", "model_sha256": "model_sha256",
        "method_sha256": "method_sha256", "source_mask": "source_mask",
        "q_hat": "q_hat", "unknown": "unknown", "b": "b", "d": "d",
        "window_end_s": "window_end_s", "input_cutoff_s": "input_cutoff_s",
        "source_decision_s": "decision_s", "requested_cutoff_s": "requested_cutoff_s",
        "source_adapter_version": "adapter_version", "source_timing": "timing",
        "clock_domain": "clock_domain",
    }
    result = {new: copy.deepcopy(estimate.get(old)) for new, old in mapping.items()}
    result.update(
        schema_version=CONTRACT_VERSION, experimental=True,
        transfer_accuracy_validated=False,
        original_transfer_accuracy_claim=estimate.get("transfer_accuracy_validated"),
        semantics="Unvalidated controlled-activity estimate; technical admissibility only.",
    )
    return result


def check_state(state, now_s, observation_cutoff_s):
    """Return every detected rejection reason; any reason selects a0 downstream."""
    reasons = []
    if not _number(now_s) or now_s < 0:
        reasons.append("invalid_controller_time")
    if not _number(observation_cutoff_s) or observation_cutoff_s < 0:
        reasons.append("invalid_observation_cutoff")
    if _number(now_s) and _number(observation_cutoff_s) and observation_cutoff_s > now_s:
        reasons.append("future_observation_cutoff")
    age = None
    if not isinstance(state, dict):
        reasons.append("state_missing")
    else:
        if state.get("schema_version") != CONTRACT_VERSION:
            reasons.append("state_contract_version_mismatch")
        if state.get("variant") != PRIMARY_VARIANT:
            reasons.append("unsupported_estimator_variant")
        if state.get("model_sha256") != MODEL_SHA256:
            reasons.append("model_digest_mismatch")
        if state.get("method_sha256") != METHOD_SHA256:
            reasons.append("method_digest_mismatch")
        mask = state.get("source_mask")
        if (not isinstance(mask, list) or not all(isinstance(x, int) and not isinstance(x, bool) for x in mask)
                or mask != EXPECTED_MASK):
            reasons.append("source_mask_mismatch")
        if state.get("clock_domain") != "run_relative_common_monotonic":
            reasons.append("clock_domain_mismatch")
        if state.get("source_timing") != "causal_on_demand_shadow":
            reasons.append("unsupported_source_timing")
        if state.get("transfer_accuracy_validated") is not False or state.get("original_transfer_accuracy_claim") is not False:
            reasons.append("unsupported_transfer_validation_claim")
        if state.get("experimental") is not True:
            reasons.append("experimental_designation_missing")
        q = state.get("q_hat")
        if not isinstance(q, int) or isinstance(q, bool) or q not in range(6):
            reasons.append("unknown_or_invalid_class")
        if state.get("unknown") is not False:
            reasons.append("estimator_abstained")
        d = state.get("d")
        if not _number(d) or not 0 < d <= 1:
            reasons.append("observations_unavailable_or_invalid")
        elif abs(d - sum(EXPECTED_MASK)/len(EXPECTED_MASK)) > 1e-8:
            reasons.append("availability_mask_disagreement")
        b = state.get("b")
        if (not isinstance(b, list) or len(b) != 6
                or not all(_number(x) and x >= 0 for x in b)
                or abs(sum(b)-1.0) > 1e-8):
            reasons.append("invalid_confidence_vector")
        time_keys = ("window_end_s", "input_cutoff_s", "source_decision_s", "requested_cutoff_s")
        if not all(_number(state.get(k)) and state[k] >= 0 for k in time_keys):
            reasons.append("invalid_state_timestamps")
        else:
            window, feed, decided, requested = (state[k] for k in time_keys)
            if abs(window-feed) > 1e-9:
                reasons.append("window_input_cutoff_mismatch")
            if decided < window or requested < window or decided < requested:
                reasons.append("state_precedes_available_input")
            if _number(now_s) and decided > now_s:
                reasons.append("state_computed_in_future")
            if _number(observation_cutoff_s) and requested > observation_cutoff_s + 1e-9:
                reasons.append("state_uses_later_observation")
            if _number(now_s):
                age = now_s-window
                if age < 0:
                    reasons.append("future_state_window")
                elif age > MAX_STATE_AGE_S + 1e-9:
                    reasons.append("state_stale")
    return {
        "gate_version": GATE_VERSION, "experimental": True,
        "transfer_accuracy_validated": False,
        "admissible": not reasons, "rejection_reasons": reasons,
        "state_age_s": age, "maximum_state_age_s": MAX_STATE_AGE_S,
        "freshness_basis": "one unchanged lab02 window, fixed before this engineering series",
        "class_filter": "all known classes 0..5; no phase preference",
        "phase_conditioned_hypotheses": False,
        "meaning": "Technical contract result, not a statement of classifier accuracy.",
    }


def public_snapshot(snapshot, cutoff_s):
    """Selectors see only public causal HTTP metadata and the current schema."""
    if not isinstance(snapshot, dict) or not _number(cutoff_s) or cutoff_s < 0:
        raise ValueError("Invalid public snapshot/cutoff")
    config = snapshot.get("config", {})
    schemas = config.get("schemas", {})
    clean_config = {k: copy.deepcopy(config.get(k)) for k in ("endpoint_version", "binding_version")}
    clean_config["schemas"] = {
        key: {field: copy.deepcopy(value.get(field)) for field in ("dependencies", "gateway_available")}
        for key, value in schemas.items() if isinstance(key, str) and isinstance(value, dict)
    }
    events = []
    for event in snapshot.get("events", []):
        if not isinstance(event, dict):
            raise ValueError("Malformed event")
        received = event.get("received_s")
        if not _number(received) or received < 0:
            raise ValueError("Invalid observed receipt time")
        # The frozen feature interface uses a strict right window boundary.
        if received >= cutoff_s or event.get("source") != "http":
            continue
        occurred = event.get("occurred_s")
        if not _number(occurred) or occurred < 0 or occurred > received:
            raise ValueError("Invalid observed occurrence time")
        events.append({k: copy.deepcopy(event[k]) for k in PUBLIC_HTTP_FIELDS if k in event})
    return {"events": events, "config": clean_config, "end_s": cutoff_s}


def decide(policy, snapshot, observation_cutoff_s, state, clock, seed):
    """Candidate selection plus a common state gate, with actual decision time."""
    if policy not in POLICIES:
        raise ValueError("Unknown r03 policy")
    clean = public_snapshot(snapshot, observation_cutoff_s)
    fallback = random.Random(seed+100000).choice(["aE", "aS"])
    pi = choose_action(clean, observation_cutoff_s, fallback=fallback, seed=seed)
    rule = same_input_rule(clean, observation_cutoff_s, fallback, seed)
    now_s = clock()
    gate = check_state(state, now_s, observation_cutoff_s)
    candidate = {"P0": "a0", "PI_gated": pi["selected_action"], "Prule_gated": rule["selected_action"]}[policy]
    action = candidate if policy != "P0" and gate["admissible"] else "a0"
    return {
        "controller_version": "lab03-r03", "policy": policy,
        "experimental": True, "transfer_accuracy_validated": False,
        "decision_s": now_s, "observation_cutoff_s": observation_cutoff_s,
        "state": copy.deepcopy(state), "state_gate": gate,
        "candidate_action": candidate, "selected_action": action,
        "reason": "static_control" if policy == "P0" else "experimental_gate_passed" if gate["admissible"] else "state_gate_rejected",
        "pi_candidate": pi, "prule_candidate": rule,
        "selector_input_sha256": hashlib.sha256(json.dumps(clean, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "state_used_for_admissibility": policy != "P0",
        "state_used_to_rank_mutations": False,
        "same_input_comparator": "Prule_gated; not Pstate",
    }
