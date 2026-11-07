"""lab03 integration contract v3: lab02 V4 decision -> state record, gate, profile and selector.

lab03 side of experiments/article2-attack-state-lab-v02/config/lab02_lab03_interface_v1_draft.json
(rules lab02-lab03-phase-set-rules-v1). Nothing here is tuned or measured:

* a profile carries the three explicit parameters of the contract,
  max_state_age_upper_s, max_evidence_age_upper_s and tau. While any of them is
  unset the profile is ``unconfigured``: every diagnostic is still computed, but a
  state-using policy withholds mutation (a0, reason profile_unconfigured). Tests
  use values explicitly marked as fixture values; there are no hidden defaults;
* the age limit and tau are chosen by different procedures (full-path latency
  measurement to controller use; POLICY selection after calibration), so they are
  never derived here from one another or from a single collection;
* the adapter reads one row of entity_decision_v4.decide() plus the lab02
  envelope (identity, timing intervals, support, OOD, effects); the gate applies
  the source/time/ontology checks and keeps every refusal reason; the point
  refusal (confidence/margin) is kept separately from the hard refusals, so a
  phase-set policy may interpret a valid calibrated distribution under tau;
* the selector applies the contract rules over six-state sets with
  hypotheses_v3: q0 in the admitted set vetoes mutation, an information tie is
  actionable with the frozen tiebreaker, no information basis -> a0; there is no
  declared six-state Pstate table, hence no reserve in this draft.

``true_phase_included`` of the r04 oracle experiments is not part of this record:
exclusion of the true state is a set error established by independent evaluation,
not a refusal the working controller can recognise.
"""
from __future__ import annotations

import copy
import hashlib
import json

import hypotheses_v3

STATE_CONTRACT_VERSION = "lab03-state-contract-v3-draft"
GATE_VERSION = "lab03-integration-gate-v3-draft"
SELECTOR_VERSION = "lab03-integration-selector-v3-draft"
RULES_ID = "lab02-lab03-phase-set-rules-v1"
ONTOLOGY_VERSION = hypotheses_v3.ONTOLOGY_VERSION
STATES = hypotheses_v3.STATES
POLICIES = ("P0", "PI_six")
PROFILE_PARAMETERS = ("max_state_age_upper_s", "max_evidence_age_upper_s", "tau")
REQUIRED_IDENTITY = ("source_method_and_model_digest", "calibration_and_policy_digest", "ontology_version",
                     "entity_and_target_scope", "source_boot_and_producer_epochs", "reference_clock_domain",
                     "source_evidence_ids", "state_distribution", "state_acceptance_and_refusal_reasons",
                     "source_support_mask", "OOD_status", "original_timing",
                     "observable_effects_and_configuration_versions")
REQUIRED_TIMES = ("source_occurrence_interval", "source_first_receipt_interval", "proof_complete_interval",
                  "original_logical_input_cutoff", "state_asof_interval", "actual_admitted_at_interval",
                  "actual_computed_at_interval", "controller_received_interval", "controller_decision_interval")
FORBIDDEN_FIELDS = ("private_actor", "cohort_role", "oracle_phase", "future_outcome", "renamed_sid",
                    "approved_role_as_benign_evidence", "fixture_arm", "assigned_load")
# V4 refusal reasons that only withhold the point state; a calibrated distribution stays interpretable under tau.
POINT_ONLY_REFUSALS = frozenset(("confidence_below_POLICY_threshold", "margin_below_POLICY_threshold"))


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value


def _interval(value):
    return (isinstance(value, (list, tuple)) and len(value) == 2 and all(_number(v) and v >= 0 for v in value)
            and value[0] <= value[1])


def profile(*, max_state_age_upper_s=None, max_evidence_age_upper_s=None, tau=None, fixture=False, fixture_note=None):
    """Explicit integration profile. Unset parameters make it unconfigured; fixture values must be marked."""
    for name, value in (("max_state_age_upper_s", max_state_age_upper_s), ("max_evidence_age_upper_s", max_evidence_age_upper_s)):
        if value is not None and not (_number(value) and value > 0):
            raise ValueError(name + " must be a positive number or None")
    if tau is not None and not (_number(tau) and 0 < tau <= 1):
        raise ValueError("tau must be in (0, 1] or None")
    if fixture and not (isinstance(fixture_note, str) and fixture_note.strip()):
        raise ValueError("fixture values must be explicitly marked with a fixture_note")
    if not fixture and any(v is not None for v in (max_state_age_upper_s, max_evidence_age_upper_s, tau)) and fixture_note is None:
        raise ValueError("measured or selected values need a provenance note (fixture_note=None only for unconfigured profiles)")
    values = {"max_state_age_upper_s": max_state_age_upper_s, "max_evidence_age_upper_s": max_evidence_age_upper_s, "tau": tau}
    missing = [k for k, v in values.items() if v is None]
    return {"contract": STATE_CONTRACT_VERSION, "rules_id": RULES_ID, "ontology_version": ONTOLOGY_VERSION,
            **values, "status": "unconfigured" if missing else "configured", "missing": missing,
            "fixture": bool(fixture), "provenance": fixture_note,
            "automatic_mutation_allowed": not missing,
            "selection_procedures": {"age_limits": "full-path latency measurement to controller use",
                                     "tau": "POLICY selection after calibration with coverage, set-error and withheld-action checks"}}


def candidate_set(distribution, tau):
    """Smallest probability-ranked set whose cumulative mass reaches tau; boundary ties are included."""
    if distribution is None or len(distribution) != len(STATES) or not all(_number(p) and p >= 0 for p in distribution):
        raise ValueError("distribution over the six V4 states required")
    if not (_number(tau) and 0 < tau <= 1):
        raise ValueError("tau must be in (0, 1]")
    ranked = sorted(zip(distribution, STATES), key=lambda item: (-item[0], item[1]))
    chosen, mass = [], 0.0
    for p, label in ranked:
        chosen.append(label)
        mass += p
        if mass >= tau - 1e-12:
            boundary = p
            chosen += [lab for q, lab in ranked if q == boundary and lab not in chosen]
            break
    return sorted(chosen, key=STATES.index)


def adapt_v4(v4_row, envelope, *, now_s, observation_cutoff_s, controller_clock_domain, profile):
    """Build the v3 state record from one V4 decision row and the lab02 envelope, then gate it."""
    if not isinstance(v4_row, dict) or not isinstance(envelope, dict):
        raise ValueError("v4_row and envelope must be dicts")
    reasons, hard, point_only = [], [], []
    missing_identity = [k for k in REQUIRED_IDENTITY if k not in envelope]
    if missing_identity:
        hard.append("missing_identity_fields:" + ",".join(missing_identity))
    forbidden = [k for k in FORBIDDEN_FIELDS if k in envelope or k in v4_row]
    if forbidden:
        hard.append("forbidden_field_present:" + ",".join(forbidden))
    if envelope.get("ontology_version") != profile["ontology_version"]:
        hard.append("ontology_version_mismatch")
    if envelope.get("reference_clock_domain") != controller_clock_domain:
        hard.append("clock_domain_mismatch")
    timing = envelope.get("original_timing") if isinstance(envelope.get("original_timing"), dict) else {}
    missing_times = [k for k in REQUIRED_TIMES if not _interval(timing.get(k))]
    state_age = evidence_age = None
    if missing_times:
        hard.append("missing_or_invalid_timing:" + ",".join(missing_times))
    else:
        decision_upper = timing["controller_decision_interval"][1]
        state_age = decision_upper - timing["state_asof_interval"][0]
        evidence_age = decision_upper - timing["source_occurrence_interval"][0]
        if timing["state_asof_interval"][0] < timing["source_occurrence_interval"][0]:
            hard.append("state_asof_precedes_evidence")
        if timing["actual_computed_at_interval"][1] > now_s + 1e-9:
            hard.append("state_computed_in_future")
        if timing["original_logical_input_cutoff"][1] > observation_cutoff_s + 1e-9:
            hard.append("state_uses_later_observation")
        if timing["controller_received_interval"][1] > timing["controller_decision_interval"][1] + 1e-9:
            hard.append("received_after_decision")
        if timing["actual_admitted_at_interval"][0] < timing["proof_complete_interval"][0]:
            hard.append("admission_before_proof")
        if profile["max_state_age_upper_s"] is not None and state_age > profile["max_state_age_upper_s"] + 1e-9:
            hard.append("state_stale")
        if profile["max_evidence_age_upper_s"] is not None and evidence_age > profile["max_evidence_age_upper_s"] + 1e-9:
            hard.append("evidence_stale")
    ood = envelope.get("OOD_status") if isinstance(envelope.get("OOD_status"), dict) else {}
    if ood.get("ood") is not False:
        hard.append("ood_or_unknown_support")
    if envelope.get("source_support_mask") is not True:
        hard.append("source_support_unavailable")
    distribution = v4_row.get("distribution")
    if distribution is None or len(distribution) != len(STATES):
        hard.append("distribution_unavailable")
    if v4_row.get("automatic_defender_action_authorized") is not False:
        hard.append("v4_row_authorization_field_invalid")
    v4_reasons = list(v4_row.get("reasons") or [])
    point_only = [r for r in v4_reasons if r in POINT_ONLY_REFUSALS]
    other_v4 = [r for r in v4_reasons if r not in POINT_ONLY_REFUSALS]
    if other_v4:
        hard.append("v4_refusal:" + ",".join(sorted(other_v4)))
    accepted = v4_row.get("accepted") is True and v4_row.get("state") in range(len(STATES))
    point_state = "q" + str(v4_row["state"]) if accepted else None
    candidates, candidate_reason = None, None
    if distribution is not None and len(distribution) == len(STATES):
        if profile["tau"] is None:
            candidate_reason = "tau_unconfigured"
        else:
            candidates = candidate_set(distribution, profile["tau"])
    states, states_origin = None, None
    if not hard:
        if accepted:
            states, states_origin = [point_state], "accepted_point_state"
        elif candidates is not None and not other_v4:
            states, states_origin = candidates, "calibrated_mass_set_under_point_refusal"
    # Blocking reasons decide admissibility; the point refusal is kept separately because a
    # calibrated distribution may still be interpreted as a set under tau (contract: point_refusal).
    blocking = (["profile_unconfigured"] if profile["status"] != "configured" else []) + hard
    reasons = list(blocking)
    if not accepted:
        reasons.append("point_state_refused:" + ",".join(point_only) if point_only else "point_state_unavailable")
    if not blocking and states is None:
        blocking = blocking + ["no_admissible_state_or_set"]
        reasons.append("no_admissible_state_or_set")
    record = {
        "schema_version": STATE_CONTRACT_VERSION, "gate_version": GATE_VERSION, "rules_id": RULES_ID,
        "ontology_version": envelope.get("ontology_version"), "profile_status": profile["status"],
        "entity_scope": copy.deepcopy(envelope.get("entity_and_target_scope")),
        "entity_key": v4_row.get("entity_key"), "session_key": v4_row.get("session_key"),
        "source_digests": {"method_model": envelope.get("source_method_and_model_digest"),
                           "calibration_policy": envelope.get("calibration_and_policy_digest"),
                           "v4_model_sha256": v4_row.get("model_sha256"), "v4_policy_sha256": v4_row.get("policy_sha256")},
        "distribution": list(distribution) if distribution is not None else None,
        "point_state": point_state, "accepted": accepted, "v4_reasons": v4_reasons,
        "candidate_states": candidates, "candidate_reason": candidate_reason, "tau": profile["tau"],
        "states": states, "states_origin": states_origin,
        "clock_domain": envelope.get("reference_clock_domain"), "timing": copy.deepcopy(timing),
        "state_age_upper_s": state_age, "evidence_age_upper_s": evidence_age,
        "ood": copy.deepcopy(ood), "source_support": envelope.get("source_support_mask"),
        "effects": copy.deepcopy(envelope.get("observable_effects_and_configuration_versions")),
        "evidence_ids": copy.deepcopy(envelope.get("source_evidence_ids")),
        "gate": {"admissible": not blocking, "diagnostic_only": "profile_unconfigured" in blocking,
                 "hard_refusals": hard, "point_only_refusals": point_only, "blocking": blocking, "reasons": reasons},
        "experimental": True, "transfer_accuracy_validated": False, "automatic_defender_action_authorized": False,
    }
    record["record_sha256"] = hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode()).hexdigest()
    return record


def decide(policy, snapshot, observation_cutoff_s, record, clock, seed):
    """One integration decision. Rules of lab02-lab03-phase-set-rules-v1 over six-state sets."""
    if policy not in POLICIES:
        raise ValueError("Unknown integration policy")
    now_s = clock()
    gate = record["gate"]
    states = record["states"] if gate["admissible"] or gate["diagnostic_only"] else None
    labels = hypotheses_v3.normalize_states(states) if states is not None else None
    info = hypotheses_v3.choose_action(snapshot, observation_cutoff_s, states=states, scope=record.get("entity_scope"),
                                       fallback="a0", seed=seed)
    candidate, reason = info["selected_action"], info["reason"]
    if labels is not None and len(labels) > 1 and "q0" in labels:
        candidate, reason = "a0", "benign_phase_possible"
    elif labels == frozenset({"q0"}):
        candidate, reason = "a0", "benign_phase"
    elif info["information_action"] is None and reason != "benign_phase":
        candidate, reason = "a0", ("no_justified_choice_multiphase" if labels is not None and len(labels) > 1 else reason + "_no_reserve")
    diagnostics = {"rules_id": RULES_ID, "selector_version": SELECTOR_VERSION, "template_version": info["template_version"],
                   "information_basis_present": info["information_action"] is not None,
                   "unique_information_preference": info["reason"] == "information_preference",
                   "information_rule_action": info["selected_action"], "information_rule_reason": info["reason"],
                   "q0_veto": reason == "benign_phase_possible", "reserve_branch": None,
                   "states": sorted(labels) if labels is not None else None, "scope_applied": info["scope_applied"],
                   "diagnostic_action": candidate}
    if policy == "P0":
        candidate, reason = "a0", "static_control"
    elif not gate["admissible"]:
        candidate, reason = "a0", ("profile_unconfigured" if gate["diagnostic_only"] and not gate["hard_refusals"] else "state_gate_rejected")
    return {"controller_version": "lab03-integration-v3-draft", "policy": policy, "experimental": True,
            "transfer_accuracy_validated": False, "decision_s": now_s, "observation_cutoff_s": observation_cutoff_s,
            "state_record_sha256": record["record_sha256"], "state_gate": gate, "state_used": policy != "P0",
            "candidate_action": candidate, "selected_action": candidate, "reason": reason,
            "phase_set_rule": diagnostics, "automatic_defender_action_authorized": False}
