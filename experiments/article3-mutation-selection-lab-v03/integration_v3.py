"""lab03 integration contract v3 (draft 2): lab02 V4 prediction -> state record, gate, profile, selector.

lab03 side of experiments/article2-attack-state-lab-v02/config/lab02_lab03_interface_v1_draft.json
(rules lab02-lab03-phase-set-rules-v1, clarifications of main 53289f2). Nothing is tuned or measured:

* profile: the three explicit contract parameters max_state_age_upper_s,
  max_evidence_age_upper_s, tau. While any is unset the profile is
  ``unconfigured``: all diagnostics, no automatic mutation. No hidden defaults;
  fixture values must be marked; age limits and tau come from different procedures;
* producer envelope: 13 identity fields, 7 producer time intervals, inference
  mode, per-state support, prediction binding and digests. The consumer adds the
  two remaining times itself (controller receipt in adapt_v4, controller decision
  in decide) and re-validates clock, causality, ages and profile at every actual
  decision: an adapter record cannot stay fresh in a queue;
* scope: the V4 target_scope_id is resolved through the explicit registry of
  native_bridge_v3 into resource targets; missing or empty targets are
  ``scope_unresolved`` (unavailable for mutation, never "every resource");
  hypotheses are built from an entity-bound snapshot (events of the verified
  server session or of positively admitted bridge keys), so another session's use
  cannot mask this entity's acquisition. The SID must be non-empty on the
  prediction row and in the envelope scope and exactly equal; a side missing it
  is a hard refusal, nothing is substituted, an unverified SID binds no events;
* support: every state interpreted by a set policy needs its declared support;
  unsupported mass is never dropped and renormalized; the point refusal
  (confidence/margin) is kept separately from hard refusals;
* policies: PI_six_point (accepted point only), PI_six_hybrid (point, set only
  after a point refusal; a distinct hybrid control), PI_six_set (always the
  cumulative-mass set), PI_six_obs (phase-independent control with the same
  binding and scope) and P0. The six-state activity table of hypotheses_v3 is a
  prospective policy hypothesis compared with PI_six_obs, not a V4 implication.

``true_phase_included`` of the r04 oracle experiments is not part of this record.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math

import hypotheses_v3
import native_bridge_v3

STATE_CONTRACT_VERSION = "lab03-state-contract-v3-draft2"
GATE_VERSION = "lab03-integration-gate-v3-draft2.3"
SELECTOR_VERSION = "lab03-integration-selector-v3-draft2"
RULES_ID = "lab02-lab03-phase-set-rules-v1"
IDENTITY_FIELDS = ("public_entity_id", "server_session_id", "target_scope_id")
# How a prediction row's session_key corresponds to its server_session_id. lab02 derives the key
# (support_session_id of train_normal_reference_v4.py, main bf62bb6) as sha256 over
# [source_family, session_source_epoch, server_session_id]; the lab03 testbed keys events by the SID itself.
SESSION_KEY_RULES = ("lab02_support_session_id_v4", "server_session_id")
LAB02_SUPPORT_SESSION_FIELDS = ("source_family", "session_source_epoch", "server_session_id")
ONTOLOGY_VERSION = hypotheses_v3.ONTOLOGY_VERSION
STATES = hypotheses_v3.STATES
POLICIES = ("P0", "PI_six_obs", "PI_six_point", "PI_six_hybrid", "PI_six_set")
STATE_SOURCE = {"P0": "none", "PI_six_obs": "none", "PI_six_point": "accepted_point",
                "PI_six_hybrid": "point_then_set", "PI_six_set": "cumulative_mass_set"}
PROFILE_PARAMETERS = ("max_state_age_upper_s", "max_evidence_age_upper_s", "tau")
REQUIRED_IDENTITY = ("source_method_and_model_digest", "calibration_and_policy_digest", "ontology_version",
                     "entity_and_target_scope", "source_boot_and_producer_epochs", "reference_clock_domain",
                     "source_evidence_ids", "state_distribution", "state_acceptance_and_refusal_reasons",
                     "source_support_mask", "OOD_status", "original_timing",
                     "observable_effects_and_configuration_versions")
PRODUCER_TIMES = ("source_occurrence_interval", "source_first_receipt_interval", "proof_complete_interval",
                  "original_logical_input_cutoff", "state_asof_interval", "actual_admitted_at_interval",
                  "actual_computed_at_interval")
CONSUMER_TIMES = ("controller_received_interval", "controller_decision_interval")
FORBIDDEN_FIELDS = ("private_actor", "cohort_role", "oracle_phase", "future_outcome", "renamed_sid",
                    "approved_role_as_benign_evidence", "fixture_arm", "assigned_load")
POINT_ONLY_REFUSALS = frozenset(("confidence_below_POLICY_threshold", "margin_below_POLICY_threshold"))
INFERENCE_MODES = ("live", "retrospective_replay")
DISTRIBUTION_SUM_TOLERANCE = 1e-6


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _interval(value):
    return (isinstance(value, (list, tuple)) and len(value) == 2 and all(_number(v) and v >= 0 for v in value)
            and value[0] <= value[1])


def _nonempty(value):
    """A present identity value: a string with visible characters. None, "" and blanks are absent."""
    return isinstance(value, str) and value.strip() != ""


def _present(value):
    """A present structured value (string, dict or list): None, blank strings and empty containers are absent."""
    return _nonempty(value) if isinstance(value, str) else value not in (None, {}, [])


def lab02_canonical(value):
    """Byte-exact copy of train_normal_reference_v4.canonical (lab02, main bf62bb6), which computes support_session_id."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def lab02_support_session_id(identity):
    """support_session_id of lab02: sha256 over [source_family, session_source_epoch, server_session_id] of the identity."""
    return hashlib.sha256(lab02_canonical([identity.get(k) for k in LAB02_SUPPORT_SESSION_FIELDS])).hexdigest()


def session_key_rule_for(identity):
    """The rule an identity declares by its fields: a lab02 identity carries source_family and session_source_epoch."""
    return SESSION_KEY_RULES[0] if all(k in identity for k in ("source_family", "session_source_epoch")) else SESSION_KEY_RULES[1]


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
            "fixture": bool(fixture), "provenance": fixture_note, "automatic_mutation_allowed": not missing,
            "selection_procedures": {"age_limits": "full-path latency measurement to controller use",
                                     "tau": "POLICY selection after calibration with coverage, set-error and withheld-action checks"}}


def valid_distribution(distribution):
    """Six finite nonnegative probabilities with a normalized sum under the declared tolerance; bools rejected."""
    return (isinstance(distribution, (list, tuple)) and len(distribution) == len(STATES)
            and all(_number(p) and p >= 0 for p in distribution)
            and abs(sum(distribution) - 1.0) <= DISTRIBUTION_SUM_TOLERANCE)


def candidate_set(distribution, tau):
    """Smallest probability-ranked set whose cumulative mass reaches tau; boundary ties are included."""
    if not valid_distribution(distribution):
        raise ValueError("a valid distribution over the six V4 states is required")
    if not (_number(tau) and 0 < tau <= 1):
        raise ValueError("tau must be in (0, 1]")
    ranked = sorted(zip(distribution, STATES), key=lambda item: (-item[0], item[1]))
    chosen, mass = [], 0.0
    for p, label in ranked:
        chosen.append(label)
        mass += p
        if mass >= tau - 1e-12:
            chosen += [lab for q, lab in ranked if q == p and lab not in chosen]
            break
    return sorted(chosen, key=STATES.index)


def _ages(timing, at_s):
    return at_s - timing["state_asof_interval"][0], at_s - timing["source_occurrence_interval"][0]


def _age_refusals(timing, at_s, profile, suffix=""):
    state_age, evidence_age = _ages(timing, at_s)
    out = []
    # A negative age means a state or evidence from the future: causally inconsistent, hard refusal.
    if state_age < -1e-9:
        out.append("negative_state_age" + suffix)
    if evidence_age < -1e-9:
        out.append("negative_evidence_age" + suffix)
    if profile["max_state_age_upper_s"] is not None and state_age > profile["max_state_age_upper_s"] + 1e-9:
        out.append("state_stale" + suffix)
    if profile["max_evidence_age_upper_s"] is not None and evidence_age > profile["max_evidence_age_upper_s"] + 1e-9:
        out.append("evidence_stale" + suffix)
    return state_age, evidence_age, out


def adapt_v4(v4_row, envelope, *, received_s, observation_cutoff_s, controller_clock_domain, profile, registry,
             session_key_rule="auto"):
    """Build the v3 state record from one V4 decision row and the producer envelope; the consumer adds its receipt time."""
    if not isinstance(v4_row, dict) or not isinstance(envelope, dict):
        raise ValueError("v4_row and envelope must be dicts")
    if not (_number(received_s) and received_s >= 0):
        raise ValueError("received_s must be a finite nonnegative number")
    if not (_number(observation_cutoff_s) and observation_cutoff_s >= 0):
        raise ValueError("observation_cutoff_s must be a finite nonnegative number")
    hard = []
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
    mode = envelope.get("inference_mode")
    if mode not in INFERENCE_MODES:
        hard.append("inference_mode_unknown")
    # --- producer times, plus the consumer receipt time
    timing = copy.deepcopy(envelope.get("original_timing")) if isinstance(envelope.get("original_timing"), dict) else {}
    invented = [k for k in CONSUMER_TIMES if k in timing]
    if invented:
        hard.append("producer_invented_consumer_time:" + ",".join(invented))
    # Unknown producer times stay null (never invented); they are reported apart from malformed ones.
    unknown_times = [k for k in PRODUCER_TIMES if timing.get(k) is None]
    invalid_times = [k for k in PRODUCER_TIMES if timing.get(k) is not None and not _interval(timing.get(k))]
    missing_times = unknown_times + invalid_times
    state_age = evidence_age = None
    if unknown_times:
        hard.append("timing_unknown:" + ",".join(unknown_times))
    if invalid_times:
        hard.append("timing_invalid:" + ",".join(invalid_times))
    if not missing_times:
        timing["controller_received_interval"] = [received_s, received_s]
        if timing["state_asof_interval"][0] < timing["source_occurrence_interval"][0]:
            hard.append("state_asof_precedes_evidence")
        if timing["actual_computed_at_interval"][1] > received_s + 1e-9:
            hard.append("state_computed_after_receipt")
        if timing["original_logical_input_cutoff"][1] > observation_cutoff_s + 1e-9:
            hard.append("state_uses_later_observation")
        if timing["actual_admitted_at_interval"][0] < timing["proof_complete_interval"][0]:
            hard.append("admission_before_proof")
        # Monotone producer chain by lower bounds: occurrence <= first receipt <= proof <= admission <= computation.
        chain = ("source_occurrence_interval", "source_first_receipt_interval", "proof_complete_interval",
                 "actual_admitted_at_interval", "actual_computed_at_interval")
        for earlier, later in zip(chain, chain[1:]):
            if timing[later][0] < timing[earlier][0] - 1e-9:
                hard.append("time_order_violation:" + later + "<" + earlier)
        if timing["state_asof_interval"][1] > timing["actual_computed_at_interval"][0] + 1e-9:
            hard.append("state_asof_after_computation")
        if timing["original_logical_input_cutoff"][1] > timing["actual_computed_at_interval"][0] + 1e-9:
            hard.append("input_cutoff_after_computation")
        state_age, evidence_age, stale = _age_refusals(timing, received_s, profile, "_at_receipt")
        hard += stale
    # --- binding of the envelope to the prediction row, digests, distribution
    binding = envelope.get("prediction_binding") if isinstance(envelope.get("prediction_binding"), dict) else None
    if binding is None:
        hard.append("prediction_binding_missing")
    else:
        mismatch = [k for k in ("feature_id", "entity_key", "session_key", "model_sha256", "calibration_sha256", "policy_sha256")
                    if binding.get(k) != v4_row.get(k)]
        if binding.get("distribution") != v4_row.get("distribution"):
            mismatch.append("distribution")
        if mismatch:
            hard.append("envelope_prediction_mismatch:" + ",".join(mismatch))
    digests = envelope.get("calibration_and_policy_digest")
    if envelope.get("source_method_and_model_digest") != v4_row.get("model_sha256"):
        hard.append("model_digest_mismatch")
    if not (isinstance(digests, dict) and digests.get("calibration") == v4_row.get("calibration_sha256")
            and digests.get("policy") == v4_row.get("policy_sha256")):
        hard.append("calibration_policy_digest_mismatch")
    distribution = v4_row.get("distribution")
    if not valid_distribution(distribution):
        hard.append("distribution_invalid")
        distribution = None
    if v4_row.get("automatic_defender_action_authorized") is not False:
        hard.append("v4_row_authorization_field_invalid")
    # --- support and OOD
    ood = envelope.get("OOD_status") if isinstance(envelope.get("OOD_status"), dict) else {}
    if ood.get("ood") is not False:
        hard.append("ood_or_unknown_support")
    if envelope.get("source_support_mask") is not True:
        hard.append("source_support_unavailable")
    support = envelope.get("state_support") if isinstance(envelope.get("state_support"), dict) else None
    if support is None or any(not isinstance(support.get(s), bool) for s in STATES):
        hard.append("state_support_missing")
        support = {s: False for s in STATES}
    # --- V4 refusals: point-only versus hard
    v4_reasons = list(v4_row.get("reasons") or [])
    point_only = [r for r in v4_reasons if r in POINT_ONLY_REFUSALS]
    other_v4 = [r for r in v4_reasons if r not in POINT_ONLY_REFUSALS]
    if other_v4:
        hard.append("v4_refusal:" + ",".join(sorted(other_v4)))
    state = v4_row.get("state")
    state_valid = type(state) is int and state in range(len(STATES))
    if type(v4_row.get("accepted")) is not bool:
        hard.append("state_acceptance_invalid")
    if (state is not None and not state_valid) or (v4_row.get("accepted") is True and state is None):
        hard.append("point_state_invalid")
    accepted = v4_row.get("accepted") is True and state_valid
    point_state = "q" + str(v4_row["state"]) if accepted else None
    if point_state is not None and not support[point_state]:
        hard.append("point_state_support_unavailable")
    candidates, candidate_reason, unsupported = None, None, []
    if distribution is not None:
        if profile["tau"] is None:
            candidate_reason = "tau_unconfigured"
        else:
            candidates = candidate_set(distribution, profile["tau"])
            unsupported = [s for s in candidates if not support[s]]
            if unsupported:
                candidate_reason = "set_support_unavailable:" + ",".join(unsupported)
    else:
        candidate_reason = "distribution_invalid"
    set_usable = candidates is not None and not unsupported and not other_v4
    # --- scope: the producer's resolved resource list (bound to entity/SID/epoch and its registry version)
    # is never widened by the consumer registry; the consumer may only narrow it to resources it knows.
    identity = v4_row.get("identity") if isinstance(v4_row.get("identity"), dict) else {}
    producer_scope = envelope.get("entity_and_target_scope") if isinstance(envelope.get("entity_and_target_scope"), dict) else {}
    # The prediction row and the envelope scope must each carry a non-empty public_entity_id, server_session_id
    # and target_scope_id, and the two sides must be exactly equal. A value missing on one side is a hard refusal;
    # it is never substituted from the other side, and an unverified SID binds no events (entity_bound_snapshot).
    row_absent = [k for k in IDENTITY_FIELDS if not _nonempty(identity.get(k))]
    if not _nonempty(v4_row.get("session_key")):
        row_absent.append("session_key")
    if row_absent:
        hard.append("prediction_identity_missing:" + ",".join(row_absent))
    absent = [k for k in IDENTITY_FIELDS if not _nonempty(producer_scope.get(k))]
    if absent:
        hard.append("envelope_scope_identity_missing:" + ",".join(absent))
    mismatch = [k for k in IDENTITY_FIELDS if k not in absent and k not in row_absent and producer_scope.get(k) != identity.get(k)]
    if mismatch:
        hard.append("envelope_scope_identity_mismatch:" + ",".join(mismatch))
    # Producer-side copies of row keys (lab02 writes entity_key, session_key and session_source_epoch into the
    # scope) must equal the row exactly when present; nothing is substituted from them.
    copies = (("session_source_epoch", identity.get("session_source_epoch")), ("session_key", v4_row.get("session_key")),
              ("entity_key", v4_row.get("entity_key")))
    copy_mismatch = [k for k, v in copies if k in producer_scope and producer_scope.get(k) != v]
    if copy_mismatch:
        hard.append("envelope_scope_copy_mismatch:" + ",".join(copy_mismatch))
    # The row's session_key corresponds to its SID by an explicit, recorded rule; equality of key and SID is
    # neither assumed nor sufficient (the lab02 key is a hash over source_family, session_source_epoch and SID).
    rule = session_key_rule_for(identity) if session_key_rule == "auto" else session_key_rule
    if rule not in SESSION_KEY_RULES:
        raise ValueError("Unknown session_key rule")
    key_ok = False
    if "session_key" not in row_absent and "server_session_id" not in row_absent:
        if rule == "lab02_support_session_id_v4":
            expected_key = (lab02_support_session_id(identity)
                            if all(_present(identity.get(k)) for k in LAB02_SUPPORT_SESSION_FIELDS) else None)
        else:
            expected_key = identity.get("server_session_id")
        key_ok = expected_key is not None and v4_row.get("session_key") == expected_key
        if not key_ok:
            hard.append("prediction_session_key_mismatch:" + rule)
    sid_verified = ("server_session_id" not in row_absent + absent + mismatch and "session_key" not in row_absent
                    and not copy_mismatch and key_ok)
    verified_sid = identity.get("server_session_id") if sid_verified else None
    target_scope_id = identity.get("target_scope_id") if "target_scope_id" not in row_absent else None
    consumer_targets = native_bridge_v3.scope_targets(registry, target_scope_id)
    producer_resources = producer_scope.get("resources")
    scope_notes = []
    if isinstance(producer_resources, list) and all(_nonempty(r) for r in producer_resources):
        if consumer_targets is None:
            targets = None
            scope_notes.append("consumer_registry_lacks_scope")
        else:
            targets = [r for r in producer_resources if r in consumer_targets] or None
            dropped = [r for r in producer_resources if r not in consumer_targets]
            if dropped:
                scope_notes.append("producer_resources_unknown_to_consumer:" + ",".join(dropped))
            if targets is not None and len(targets) < len(consumer_targets):
                scope_notes.append("consumer_targets_narrowed_to_producer_list")
    else:
        # A known consumer registry is not evidence of the producer's resource scope.
        # Missing or malformed producer lists never widen the scored entity to every
        # resource of the consumer scope (integration contract, missing_or_empty_targets).
        targets = None
        scope_notes.append("producer_resources_missing" if producer_resources is None else "producer_resources_malformed")
    if producer_scope.get("registry_version") not in (None, registry["version"]):
        scope_notes.append("scope_registry_version_differs:" + str(producer_scope.get("registry_version")))
    scope = {"target_scope_id": target_scope_id, "public_entity_id": identity.get("public_entity_id"),
             "server_session_id": verified_sid, "sid_verified": sid_verified,
             "session_key_binding": {"rule": rule, "verified": bool(key_ok)},
             "session_source_epoch": identity.get("session_source_epoch"),
             "prediction_identity": {k: identity.get(k) for k in IDENTITY_FIELDS},
             "envelope_identity": {k: producer_scope.get(k) for k in IDENTITY_FIELDS},
             "source_epoch": producer_scope.get("source_epoch"), "producer_resources": producer_resources,
             "producer_registry_version": producer_scope.get("registry_version"),
             "consumer_targets": consumer_targets, "targets": targets, "resolved": bool(targets),
             "registry_version": registry["version"], "notes": scope_notes,
             "admitted_bridge_keys": list(envelope.get("admitted_bridge_keys") or [])}
    scope_block = [] if scope["resolved"] else ["scope_unresolved"]
    live_block = [] if mode == "live" else ["not_live_inference"]
    blocking = (["profile_unconfigured"] if profile["status"] != "configured" else []) + hard + scope_block + live_block
    reasons = list(blocking)
    if not accepted:
        reasons.append("point_state_refused:" + ",".join(point_only) if point_only else "point_state_unavailable")
    record = {
        "schema_version": STATE_CONTRACT_VERSION, "gate_version": GATE_VERSION, "rules_id": RULES_ID,
        "ontology_version": envelope.get("ontology_version"), "profile_status": profile["status"],
        "inference_mode": mode, "entity_scope": scope,
        "entity_key": v4_row.get("entity_key"), "session_key": v4_row.get("session_key"),
        "source_digests": {"method_model": envelope.get("source_method_and_model_digest"),
                           "calibration_policy": copy.deepcopy(digests)},
        "distribution": list(distribution) if distribution is not None else None,
        "point_state": point_state, "accepted": accepted, "v4_reasons": v4_reasons,
        "candidate_states": candidates, "candidate_reason": candidate_reason, "set_usable": set_usable,
        "state_support": dict(support), "tau": profile["tau"],
        "clock_domain": envelope.get("reference_clock_domain"), "timing": timing,
        "state_age_at_receipt_s": state_age, "evidence_age_at_receipt_s": evidence_age,
        "ood": copy.deepcopy(ood), "source_support": envelope.get("source_support_mask"),
        "effects": copy.deepcopy(envelope.get("observable_effects_and_configuration_versions")),
        "evidence_ids": copy.deepcopy(envelope.get("source_evidence_ids")),
        "gate": {"admissible": not blocking, "diagnostic_only": bool(blocking) and not hard,
                 "hard_refusals": hard, "point_only_refusals": point_only, "blocking": blocking, "reasons": reasons},
        "experimental": True, "transfer_accuracy_validated": False, "automatic_defender_action_authorized": False,
    }
    record["record_sha256"] = hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode()).hexdigest()
    return record


def diagnostic_exchange(v4_row, envelope, snapshot, *, native_events=None, received_s, observation_cutoff_s,
                        controller_clock_domain, profile, registry, clock, seed=0):
    """Diagnostic exchange: the record and every policy's decision diagnostics, with no action authorised.

    Usable while the working profile is unconfigured and the producer still sends
    unknown times or partial support; nothing here authorises a mutation.
    """
    bridged = native_bridge_v3.bridge_native(native_events or [], registry, observation_cutoff_s)
    merged = {"events": list(snapshot.get("events", [])) + bridged["events"], "config": snapshot.get("config"),
              "end_s": snapshot.get("end_s")}
    record = adapt_v4(v4_row, envelope, received_s=received_s, observation_cutoff_s=observation_cutoff_s,
                      controller_clock_domain=controller_clock_domain, profile=profile, registry=registry)
    decisions = {policy: decide(policy, merged, observation_cutoff_s, record, clock, seed, profile=profile) for policy in POLICIES}
    return {"exchange_mode": "diagnostic", "contract": STATE_CONTRACT_VERSION, "profile_status": profile["status"],
            "record": record, "bridge": {"bridge_version": bridged["bridge_version"], "events": len(bridged["events"]),
                                         "unresolved": bridged["unresolved"]},
            "decisions": decisions, "automatic_defender_action_authorized": False,
            "actions_executed": [], "note": "diagnostic exchange only; no policy output is acted upon"}


def entity_bound_snapshot(snapshot, record):
    """Events of the verified server session or of positively admitted bridge keys; unbound events are counted, not used.

    The binding key is the SID verified by adapt_v4 (present on both sides and equal). While it is unverified
    nothing binds: the row's own session_key and the bridge keys are not substitutes for the entity identity."""
    sid = record["entity_scope"]["server_session_id"]
    epoch = record["entity_scope"].get("session_source_epoch")
    keys = ({sid} | set(record["entity_scope"]["admitted_bridge_keys"])) if sid else set()
    keys.discard(None)
    events = snapshot.get("events", [])

    def same_epoch(e):
        # An event that names its source epoch must name the entity's; testbed events without one are not rejected.
        ev = e.get("session_source_epoch", e.get("source_epoch"))
        return ev is None or epoch is None or ev == epoch

    bound = [e for e in events if e.get("session_key") in keys and same_epoch(e)]
    unbound = sum(1 for e in events if not e.get("session_key"))
    foreign = sum(1 for e in events if e.get("session_key") and e.get("session_key") not in keys)
    epoch_foreign = sum(1 for e in events if e.get("session_key") in keys and not same_epoch(e))
    unavailable = bool(events) and (not keys or not any(e.get("session_key") for e in events))
    return ({"events": bound, "config": snapshot.get("config"), "end_s": snapshot.get("end_s")},
            {"bound": len(bound), "unbound": unbound, "foreign": foreign, "epoch_foreign": epoch_foreign,
             "binding_unavailable": unavailable, "sid_verified": bool(sid), "source_epoch_checked": epoch is not None,
             "binding_keys": sorted(keys)})


def _states_for(policy, record):
    source = STATE_SOURCE[policy]
    if source == "none":
        return None, "phase_independent"
    if source == "accepted_point":
        return ([record["point_state"]], "accepted_point_state") if record["accepted"] else (None, "point_state_unavailable")
    if source == "point_then_set":
        if record["accepted"]:
            return [record["point_state"]], "accepted_point_state"
        return (record["candidate_states"], "cumulative_mass_set_after_point_refusal") if record["set_usable"] else (None, "set_unavailable:" + str(record["candidate_reason"]))
    return (record["candidate_states"], "cumulative_mass_set") if record["set_usable"] else (None, "set_unavailable:" + str(record["candidate_reason"]))


def decide(policy, snapshot, observation_cutoff_s, record, clock, seed, *, profile):
    """One integration decision with decision-time re-validation (rules lab02-lab03-phase-set-rules-v1)."""
    if policy not in POLICIES:
        raise ValueError("Unknown integration policy")
    if not (_number(observation_cutoff_s) and observation_cutoff_s >= 0):
        raise ValueError("observation_cutoff_s must be a finite nonnegative number")
    now_s = clock()
    if not (_number(now_s) and now_s >= 0):
        raise ValueError("controller decision time must be a finite nonnegative number")
    timing = copy.deepcopy(record["timing"])
    gate = copy.deepcopy(record["gate"])
    decision_block = []
    if "controller_received_interval" in timing:
        timing["controller_decision_interval"] = [now_s, now_s]
        if timing["controller_received_interval"][1] > now_s + 1e-9:
            decision_block.append("received_after_decision")
        state_age, evidence_age, stale = _age_refusals(timing, now_s, profile, "_at_decision")
        decision_block += stale
    else:
        state_age = evidence_age = None
    if profile["status"] != "configured" and "profile_unconfigured" not in gate["blocking"]:
        decision_block.append("profile_unconfigured")
    blocking = list(gate["blocking"]) + decision_block
    admissible = not blocking
    bound, binding = entity_bound_snapshot(snapshot, record)
    if binding["binding_unavailable"]:
        blocking.append("entity_binding_unavailable")
        admissible = False
    states, states_origin = _states_for(policy, record)
    if STATE_SOURCE[policy] != "none" and states is None:
        blocking.append(states_origin)
        admissible = False
    labels = hypotheses_v3.normalize_states(states) if states is not None else None
    scope = {"targets": record["entity_scope"]["targets"]} if record["entity_scope"]["resolved"] else None
    info = hypotheses_v3.choose_action(bound, observation_cutoff_s, states=states, scope=scope, fallback="a0", seed=seed)
    broad = hypotheses_v3.choose_action(snapshot, observation_cutoff_s, states=states, scope=scope, fallback="a0", seed=seed)
    candidate, reason = info["selected_action"], info["reason"]
    if labels is not None and len(labels) > 1 and "q0" in labels:
        candidate, reason = "a0", "benign_phase_possible"
    elif labels == frozenset({"q0"}):
        candidate, reason = "a0", "benign_phase"
    elif info["information_action"] is None and reason != "benign_phase":
        candidate, reason = "a0", ("no_justified_choice_multiphase" if labels is not None and len(labels) > 1 else reason + "_no_reserve")
    diagnostics = {"rules_id": RULES_ID, "selector_version": SELECTOR_VERSION, "template_version": info["template_version"],
                   "state_source": STATE_SOURCE[policy], "states_used": sorted(labels) if labels is not None else None,
                   "states_origin": states_origin, "scope_applied": info["scope_applied"],
                   "information_basis_present": info["information_action"] is not None,
                   "unique_information_preference": info["reason"] == "information_preference",
                   "information_rule_action": info["selected_action"], "information_rule_reason": info["reason"],
                   "q0_veto": reason == "benign_phase_possible", "reserve_branch": None, "diagnostic_action": candidate,
                   "broad_mixed_flow_diagnostic": {"action": broad["selected_action"], "reason": broad["reason"],
                                                   "note": "all sessions pooled; separately named control, never the decision basis"},
                   "entity_binding": binding, "state_age_at_decision_s": state_age, "evidence_age_at_decision_s": evidence_age,
                   "decision_time_refusals": decision_block}
    if policy == "P0":
        candidate, reason = "a0", "static_control"
    elif not admissible:
        if "profile_unconfigured" in blocking and not gate["hard_refusals"] and len(blocking) == 1:
            candidate, reason = "a0", "profile_unconfigured"
        else:
            candidate, reason = "a0", "state_gate_rejected"
    return {"controller_version": "lab03-integration-v3-draft2", "policy": policy, "experimental": True,
            "transfer_accuracy_validated": False, "decision_s": now_s, "observation_cutoff_s": observation_cutoff_s,
            "state_record_sha256": record["record_sha256"], "timing": timing,
            "state_gate": {**gate, "admissible": admissible, "blocking": blocking}, "state_used": STATE_SOURCE[policy] != "none",
            "candidate_action": candidate, "selected_action": candidate, "reason": reason,
            "phase_set_rule": diagnostics, "automatic_defender_action_authorized": False}
