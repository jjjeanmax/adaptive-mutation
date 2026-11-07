"""lab03 r04 policies, oracle state contract and a fail-closed state gate.

Policies (all receive the same public snapshot; only the listed inputs are read):

  P0        a0 always
  PE / PS   aE / aS always
  Pstate    phase table only (STATE_TABLE, declared before any r04 series)
  Prule     r03 same_input_rule: last used dependency, no catalog events, no phase
  PI_obs    hypotheses_v2 over uses and acquisitions, phases=None
  PI_phase  hypotheses_v2 with the admissible phase set from the state contract

The state contract carries either the frozen lab02 estimate (r03 contract) or
an oracle phase derived by the evaluator from the agent's private stage log.
The oracle is a development device for decoupling lab03 from lab02 accuracy;
every record says so. Noise epsilon replaces the phase by a confusable
neighbour with probability epsilon using a registered seed.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import random

from hypotheses_v2 import PHASE_CODES, PHASES, choose_action, normalize_phases
from run_pilot import same_input_rule

# PI_set (7 Nov 2026, interface decisions): PI_phase semantics for one phase; for a phase set with no
# justified information preference the explicit rule is a0, never a random E/S fallback.
POLICIES = ("P0", "PE", "PS", "Pstate", "Prule", "PI_obs", "PI_phase", "PI_set")
PHASE_SET_SELECTOR_VERSION = "lab03-r04-phase-set-selector-v1"
ORACLE_VARIANT = "oracle-scenario-phase-v1"
STATE_CONTRACT_VERSION = "lab03-state-contract-v2"
GATE_VERSION = "lab03-r04-state-gate-v1"
MAX_STATE_AGE_S = 0.2
# Declared before the r04 pilot; a tuning series may replace it only by a new version.
STATE_TABLE = {"q0": "a0", "q1": "aE", "q3": "aS", "q4": "aE"}
STATE_TABLE_VERSION = "lab03-pstate-table-v0-declared-untuned"
CONFUSION = {"q1": "q3", "q3": "q4", "q4": "q3", "q0": "q1"}
PUBLIC_HTTP_FIELDS = (
    "event_id", "source", "occurred_s", "received_s", "target", "path", "method",
    "status", "bytes", "latency_ms", "resource_id", "endpoint_version",
    "binding_version", "access_path", "advertised",
)
PUBLIC_ADVERTISED_FIELDS = ("resource_id", "endpoint_version", "binding_version")


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def oracle_state(true_phase, *, cutoff_s, now_s, epsilon=0.0, seed=0, ambiguity=0.0):
    """Evaluator-side oracle: the agent's scenario stage mapped to a phase label.

    The evaluator calls this after the public snapshot is frozen. The returned
    record is the only thing the controller sees; the stage log itself stays
    private. epsilon>0 produces a registered, reproducible wrong label.
    """
    if true_phase not in PHASES:
        raise ValueError("unknown scenario phase label")
    if not (_number(epsilon) and 0 <= epsilon <= 1):
        raise ValueError("epsilon must be in [0,1]")
    if not (_number(ambiguity) and 0 <= ambiguity <= 1):
        raise ValueError("ambiguity must be in [0,1]")
    noised = random.Random(seed).random() < epsilon
    delivered = CONFUSION[true_phase] if noised else true_phase
    # Registered ambiguity arm with its own seed stream (seed + 500000: distinct from the epsilon
    # stream of every case; seed + 1 would coincide with the next case's epsilon seed). The
    # delivered set is {true phase, confusable neighbour}; the true phase is included by construction.
    # Ambiguity is drawn only for an undistorted phase, so its nominal frequency is (1 - epsilon) * ambiguity.
    ambiguous = (not noised) and random.Random(seed + 500000).random() < ambiguity
    phases = sorted({true_phase, CONFUSION[true_phase]}) if ambiguous else [delivered]
    return {
        "schema_version": STATE_CONTRACT_VERSION, "variant": ORACLE_VARIANT,
        "oracle": True, "experimental": True, "transfer_accuracy_validated": False,
        "phases": phases, "q_hat": None if ambiguous else PHASE_CODES[delivered], "unknown": False,
        "epsilon": epsilon, "noised": noised, "ambiguity": ambiguity, "ambiguous": ambiguous,
        "true_phase_included": true_phase in phases, "window_end_s": cutoff_s,
        "input_cutoff_s": cutoff_s, "requested_cutoff_s": cutoff_s, "source_decision_s": now_s,
        "clock_domain": "run_relative_common_perf_counter",
        "semantics": "Scenario stage label supplied by the evaluator; not an estimate from telemetry.",
    }


def lab02_state(estimate, *, cutoff_s):
    """Wrap a frozen lab02 shadow estimate into the v2 contract (diagnostic use)."""
    if not isinstance(estimate, dict):
        return None
    q = estimate.get("q_hat")
    label = next((k for k, v in PHASE_CODES.items() if v == q), None)
    return {
        "schema_version": STATE_CONTRACT_VERSION, "variant": estimate.get("variant"),
        "oracle": False, "experimental": True, "transfer_accuracy_validated": False,
        "phases": [label] if label else [], "q_hat": q, "unknown": estimate.get("unknown"),
        "epsilon": None, "noised": False, "window_end_s": estimate.get("window_end_s"),
        "input_cutoff_s": estimate.get("input_cutoff_s"), "requested_cutoff_s": estimate.get("requested_cutoff_s"),
        "source_decision_s": estimate.get("decision_s"), "clock_domain": estimate.get("clock_domain"),
        "semantics": "Unvalidated frozen lab02 estimate; technical admissibility only.",
    }


def check_state(state, now_s, observation_cutoff_s):
    """Fail-closed admissibility: any reason selects a0 for state-using policies."""
    reasons = []
    if not _number(now_s) or now_s < 0:
        reasons.append("invalid_controller_time")
    if not _number(observation_cutoff_s) or observation_cutoff_s < 0:
        reasons.append("invalid_observation_cutoff")
    age = None
    if not isinstance(state, dict):
        reasons.append("state_missing")
    else:
        if state.get("schema_version") != STATE_CONTRACT_VERSION:
            reasons.append("state_contract_version_mismatch")
        if state.get("experimental") is not True or state.get("transfer_accuracy_validated") is not False:
            reasons.append("experimental_designation_missing")
        if state.get("unknown") is not False:
            reasons.append("estimator_abstained")
        if normalize_phases(state.get("phases")) is None:
            reasons.append("unknown_or_invalid_class")
        keys = ("window_end_s", "input_cutoff_s", "requested_cutoff_s", "source_decision_s")
        if not all(_number(state.get(k)) and state[k] >= 0 for k in keys):
            reasons.append("invalid_state_timestamps")
        else:
            window, feed, requested, decided = (state[k] for k in keys)
            if abs(window - feed) > 1e-9:
                reasons.append("window_input_cutoff_mismatch")
            if decided < window or requested < window:
                reasons.append("state_precedes_available_input")
            if _number(now_s) and decided > now_s + 1e-9:
                reasons.append("state_computed_in_future")
            if _number(observation_cutoff_s) and requested > observation_cutoff_s + 1e-9:
                reasons.append("state_uses_later_observation")
            if _number(now_s):
                age = now_s - window
                if age < 0:
                    reasons.append("future_state_window")
                elif age > MAX_STATE_AGE_S + 1e-9:
                    reasons.append("state_stale")
    return {"gate_version": GATE_VERSION, "admissible": not reasons, "rejection_reasons": reasons,
            "state_age_s": age, "maximum_state_age_s": MAX_STATE_AGE_S,
            "oracle": bool(isinstance(state, dict) and state.get("oracle")),
            "meaning": "Technical contract result, not a statement of classifier accuracy."}


def public_snapshot(snapshot, cutoff_s):
    """Selectors see public causal HTTP metadata, advertised descriptors and schema."""
    if not isinstance(snapshot, dict) or not _number(cutoff_s) or cutoff_s < 0:
        raise ValueError("Invalid public snapshot/cutoff")
    config = snapshot.get("config", {})
    clean_config = {k: copy.deepcopy(config.get(k)) for k in ("endpoint_version", "binding_version")}
    clean_config["schemas"] = {
        key: {field: copy.deepcopy(value.get(field)) for field in ("dependencies", "gateway_available")}
        for key, value in config.get("schemas", {}).items() if isinstance(key, str) and isinstance(value, dict)
    }
    events = []
    for event in snapshot.get("events", []):
        if not isinstance(event, dict):
            raise ValueError("Malformed event")
        received = event.get("received_s")
        if not _number(received) or received < 0:
            raise ValueError("Invalid observed receipt time")
        if received >= cutoff_s or event.get("source") != "http":
            continue
        occurred = event.get("occurred_s")
        if not _number(occurred) or occurred < 0 or occurred > received:
            raise ValueError("Invalid observed occurrence time")
        clean = {k: copy.deepcopy(event[k]) for k in PUBLIC_HTTP_FIELDS if k in event}
        if isinstance(clean.get("advertised"), dict):
            clean["advertised"] = {k: clean["advertised"].get(k) for k in PUBLIC_ADVERTISED_FIELDS}
        events.append(clean)
    return {"events": events, "config": clean_config, "end_s": cutoff_s}


def _state_action_set(state):
    """Registered Pstate table applied to a phase set: the action only if the table is unanimous."""
    labels = normalize_phases(state.get("phases")) if isinstance(state, dict) else None
    if not labels:
        return None
    actions = {STATE_TABLE[label] for label in labels}
    return next(iter(actions)) if len(actions) == 1 else None


def _state_action(state):
    labels = normalize_phases(state.get("phases")) if isinstance(state, dict) else None
    if labels is None or len(labels) != 1:
        return None
    return STATE_TABLE[next(iter(labels))]


def decide(policy, snapshot, observation_cutoff_s, state, clock, seed):
    """One decision for one policy; the shared gate applies to state-using arms."""
    if policy not in POLICIES:
        raise ValueError("Unknown r04 policy")
    clean = public_snapshot(snapshot, observation_cutoff_s)
    fallback_rng = random.Random(seed + 100000)
    fallback = fallback_rng.choice(["aE", "aS"])
    now_s = clock()
    gate = check_state(state, now_s, observation_cutoff_s)
    phases = state.get("phases") if gate["admissible"] and isinstance(state, dict) else None
    candidates = {
        "pi_obs": choose_action(clean, observation_cutoff_s, phases=None, fallback=fallback, seed=seed),
        "pi_phase": choose_action(clean, observation_cutoff_s, phases=phases, fallback=fallback, seed=seed),
        "pi_set": choose_action(clean, observation_cutoff_s, phases=phases, fallback="a0", seed=seed),
        "prule": same_input_rule(clean, observation_cutoff_s, fallback, seed),
        "pstate": _state_action(state) if gate["admissible"] else None,
    }
    uses_state = policy in ("Pstate", "PI_phase", "PI_set")
    if policy == "P0":
        candidate, reason = "a0", "static_control"
    elif policy in ("PE", "PS"):
        candidate, reason = {"PE": "aE", "PS": "aS"}[policy], "fixed_type"
    elif policy == "Prule":
        candidate, reason = candidates["prule"]["selected_action"], candidates["prule"]["reason"]
    elif policy == "PI_obs":
        candidate, reason = candidates["pi_obs"]["selected_action"], candidates["pi_obs"]["reason"]
    elif policy == "Pstate":
        candidate, reason = (candidates["pstate"], "state_table") if candidates["pstate"] else ("a0", "state_unavailable")
    elif policy == "PI_set":
        c = candidates["pi_set"]
        candidate, reason = c["selected_action"], c["reason"]
        if c["information_action"] is None and reason != "benign_phase":
            labels = normalize_phases(phases) if phases is not None else None
            if labels is not None and len(labels) == 1 and candidates["pstate"] is not None:
                candidate, reason = candidates["pstate"], reason + "_reserve_pstate"
            elif labels is not None and len(labels) > 1:
                unanimous = _state_action_set(state)
                if unanimous is not None:
                    candidate, reason = unanimous, reason + "_reserve_pstate_unanimous"
                else:
                    candidate, reason = "a0", "no_justified_choice_multiphase"
            else:
                candidate, reason = "a0", reason + "_no_reserve"
    else:
        candidate, reason = candidates["pi_phase"]["selected_action"], candidates["pi_phase"]["reason"]
        # Abstention of the information rule resolves through the frozen Pstate reserve.
        if candidates["pi_phase"]["information_action"] is None and candidate != "a0":
            reserve = candidates["pstate"]
            if reserve is not None:
                candidate, reason = reserve, reason + "_reserve_pstate"
    action = candidate if not uses_state or gate["admissible"] else "a0"
    return {
        "controller_version": "lab03-r04", "policy": policy, "experimental": True,
        "transfer_accuracy_validated": False, "decision_s": now_s,
        "observation_cutoff_s": observation_cutoff_s, "state": copy.deepcopy(state),
        "state_gate": gate, "state_used": uses_state, "candidate_action": candidate,
        "selected_action": action,
        "reason": reason if (not uses_state or gate["admissible"]) else "state_gate_rejected",
        "fallback": fallback, "candidates": candidates,
        "state_table_version": STATE_TABLE_VERSION, "phase_set_selector_version": PHASE_SET_SELECTOR_VERSION,
        "selector_input_sha256": hashlib.sha256(json.dumps(clean, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
    }
