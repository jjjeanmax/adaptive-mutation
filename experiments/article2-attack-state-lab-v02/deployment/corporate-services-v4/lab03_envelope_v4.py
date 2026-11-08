"""Diagnostic producer metadata for the prospective Lab02 -> Lab03 contract.

The sealed projection authenticates source windows, not a caller's model output.
Prediction/processing/resolver pins belong to the explicit producer TCB. This
helper neither fits nor attests a model, grants a mutation, chooses an age/tau,
or supplies the consumer's receipt/decision timestamps. Historical logical
admission epochs are retained as diagnostics, never renamed actual live times.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
from pathlib import Path
import re

import entity_estimator_v4 as estimator
import entity_runtime_v4 as runtime
import train_normal_reference_v4 as reference

KIND = "diagnostic_lab02_lab03_producer_envelope_v4"
ONTOLOGY = "lab02.attack-state.v4"
PRODUCER_TIMES = (
    "source_occurrence_interval", "source_first_receipt_interval",
    "proof_complete_interval", "original_logical_input_cutoff",
    "state_asof_interval", "actual_admitted_at_interval",
    "actual_computed_at_interval")
CONSUMER_TIMES = ("controller_received_interval", "controller_decision_interval")
REQUIRED_GROUPS = (
    "source_method_and_model_digest", "calibration_and_policy_digest",
    "ontology_version", "entity_and_target_scope", "source_boot_and_producer_epochs",
    "reference_clock_domain", "source_evidence_ids", "state_distribution",
    "state_acceptance_and_refusal_reasons", "source_support_mask", "OOD_status",
    "original_timing", "observable_effects_and_configuration_versions")
_TOKEN = object()
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class EnvelopeError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise EnvelopeError(reason)


def canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EnvelopeError("finite_JSON_metadata_required") from exc


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def pin(value):
    need(isinstance(value, str) and _SHA.fullmatch(value), "explicit_SHA256_required")
    return value


def text(value):
    return isinstance(value, str) and bool(value) and len(value) <= 4096


def interval(value):
    need(type(value) is list and len(value) == 2 and all(
        type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in value)
        and value[0] <= value[1], "finite_ordered_reference_interval_required")
    return list(value)


def _scope_binding(identity):
    return {key: copy.deepcopy(identity[key]) for key in (
        "public_entity_id", "server_session_id", "session_source_epoch", "target_scope_id")}


def _processing_times(receipts, expected_sha, identity, feature, window, bundle_sha):
    result = {key: None for key in PRODUCER_TIMES[-2:]}
    if receipts is None:
        need(expected_sha is None, "processing_pin_without_receipts")
        return result, None
    need(type(receipts) is dict and set(receipts) == {
        "kind", "reference_clock_id", "feature_id", "source_window_id",
        "prediction_bundle_sha256", "actual_admitted_at_interval",
        "actual_computed_at_interval", "receipt_ids"}, "closed_processing_receipts_required")
    need(sha(receipts) == pin(expected_sha), "processing_receipts_pin_mismatch")
    need(receipts["kind"] == "explicit_reference_clock_processing_receipts_v1"
         and receipts["reference_clock_id"] == identity["reference_clock_id"]
         and receipts["feature_id"] == feature and receipts["source_window_id"] == window
         and receipts["prediction_bundle_sha256"] == bundle_sha,
         "processing_receipts_clock_or_prediction_binding_mismatch")
    ids = receipts["receipt_ids"]
    need(type(ids) is dict and set(ids) == set(result), "processing_receipt_ids_required")
    for key in result:
        if receipts[key] is not None:
            result[key] = interval(receipts[key])
            need(text(ids[key]), "explicit_processing_receipt_identifier_required")
        else:
            need(ids[key] is None, "missing_processing_time_cannot_have_a_receipt")
    a, c = result.values()
    need(a is None or c is None or a[1] <= c[0], "actual_computation_before_admission_or_ambiguous_order")
    return result, copy.deepcopy(receipts)


def _resolver(resolver, expected_sha, identity):
    unresolved = {"status": "scope_unresolved", "targets": None,
                  "resolver_sha256": None, "resolver_version": None,
                  "public_catalog_sha256": None, "configuration_versions": {}}
    if resolver is None:
        need(expected_sha is None, "resolver_pin_without_resolver")
        return unresolved
    need(type(resolver) is dict and set(resolver) == {
        "kind", "resolver_version", "public_catalog_sha256", "binding",
        "targets", "configuration_versions"}, "closed_public_target_resolver_required")
    need(sha(resolver) == pin(expected_sha), "public_target_resolver_pin_mismatch")
    need(resolver["kind"] == "public_entity_target_resource_resolution_v1"
         and text(resolver["resolver_version"]), "versioned_public_target_resolver_required")
    pin(resolver["public_catalog_sha256"])
    need(resolver["binding"] == _scope_binding(identity), "target_resolver_entity_or_scope_mismatch")
    targets = resolver["targets"]
    need(targets is None or type(targets) is list and all(text(v) for v in targets)
         and len(targets) == len(set(targets)), "distinct_explicit_target_resources_required")
    versions = resolver["configuration_versions"]
    need(type(versions) is dict and all(text(k) and (text(v) or type(v) is int and v >= 0)
         for k, v in versions.items()), "public_configuration_version_metadata_required")
    return {"status": "explicit_public_resolution_metadata" if targets else "scope_unresolved",
            "targets": list(targets) if targets else None, "resolver_sha256": expected_sha,
            "resolver_version": resolver["resolver_version"],
            "public_catalog_sha256": resolver["public_catalog_sha256"],
            "configuration_versions": copy.deepcopy(versions)}


class ProducedLab03EnvelopeV4:
    """Immutable metadata only; this capability is not a prediction/source proof."""
    __slots__ = ("_raw", "_authority")

    def __init__(self, value, *, _authority=None):
        need(_authority is _TOKEN, "producer_factory_required")
        object.__setattr__(self, "_raw", canonical(value))
        object.__setattr__(self, "_authority", _TOKEN)

    def __setattr__(self, name, value):
        raise AttributeError("producer envelope is immutable")

    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == _MODULE_SHA,
             "producer_or_implementation_changed")
        return json.loads(self._raw)


def produce(projected, prediction_bundle, *, feature_id, expected_bundle_sha256,
            expected_model_sha256, expected_calibration_sha256, expected_policy_sha256,
            actual_reference_receipts=None, expected_actual_receipts_sha256=None,
            target_resolver=None, expected_target_resolver_sha256=None):
    """Bind a caller-pinned runtime result to one genuine projected window.

    No model execution is repeated or authenticated here. Processing receipts
    and public resource resolution are explicitly caller-pinned TCB metadata;
    they do not derive authority from their hashes. The output is diagnostic
    even when every producer field exists: consumer clocks/profile/support
    checks and an operationally validated prediction path are still absent.
    """
    need(type(projected) is runtime.ProjectedEntityReplayV4, "genuine_projected_entity_replay_required")
    projection = projected.record()
    need(type(prediction_bundle) is dict and sha(prediction_bundle) == pin(expected_bundle_sha256),
         "pinned_prediction_bundle_required")
    need(prediction_bundle.get("kind") == "frozen_entity_state_and_effect_predictions_v4"
         and prediction_bundle.get("projection") == projection
         and prediction_bundle.get("live_inference_latency_measured") is False
         and prediction_bundle.get("automatic_defensive_mutation_authorized") is False,
         "matching_retrospective_runtime_bundle_required")
    pins = [pin(p) for p in (expected_model_sha256, expected_calibration_sha256, expected_policy_sha256)]
    need(prediction_bundle.get("score_source_sha256") == pins[0], "runtime_model_pin_mismatch")
    selected = [r for r in prediction_bundle.get("predictions", [])
                if type(r) is dict and r.get("feature_id") == feature_id]
    need(len(selected) == 1, "one_matching_prediction_required")
    row = selected[0]
    pairs = [(o, w, a) for o, w, a in zip(projected.observations(), projected.windows(), projected.effects())
             if o.record()["feature_id"] == feature_id]
    need(len(pairs) == 1, "one_original_projected_feature_required")
    observation, original_window, assessment = pairs[0]
    need(type(observation) is reference.ReferenceObservationV4, "typed_reference_observation_required")
    obs, window = observation.record(), original_window.as_record()
    identity = obs["identity"]
    need(obs["source_window_id"] == window["window_id"]
         and obs["source_window_canonical_sha256"] == sha(window)
         and all(window[k] == v for k, v in identity.items()), "original_feature_window_binding_mismatch")
    need(row.get("identity") == identity and row.get("entity_key") == estimator.observation_key(obs)
         and row.get("session_key") == obs["support_session_id"], "prediction_entity_session_binding_mismatch")
    need([row.get(k) for k in ("model_sha256", "calibration_sha256", "policy_sha256")] == pins,
         "prediction_artifact_pin_mismatch")
    need(row.get("original_scheduled_decision_epoch") == window["scheduled_decision_epoch"],
         "prediction_scheduled_anchor_binding_mismatch")
    support = assessment["supported_states"]
    need(type(support) is list and len(support) == 6 and all(type(v) is bool for v in support)
         and row.get("source_evidence_support") == support
         and assessment["source_window_id"] == window["window_id"]
         and assessment["source_window_canonical_sha256"] == sha(window), "per_state_source_support_binding_mismatch")
    need(row.get("observed_effects") == assessment["observed_effects"]
         and row.get("observable_activity") == assessment["observable_activity"], "projected_effect_binding_mismatch")
    p = row.get("distribution")
    need(p is None or type(p) is list and len(p) == 6 and all(
        type(v) in (int, float) and math.isfinite(v) and 0 <= v <= 1 for v in p)
        and math.isclose(math.fsum(p), 1., rel_tol=0., abs_tol=1e-9), "finite_normalized_six_state_distribution_required")
    accepted, candidate, state = row.get("accepted"), row.get("candidate_state"), row.get("state")
    need(type(accepted) is bool and (candidate is None or type(candidate) is int and 0 <= candidate <= 5)
         and (state is None or type(state) is int and 0 <= state <= 5), "explicit_q0_q5_or_unknown_required")
    reasons = row.get("reasons")
    need(type(reasons) is list and all(text(v) for v in reasons), "explicit_prediction_refusal_reasons_required")
    if p is None:
        need(not accepted and candidate is None and state is None, "missing_distribution_cannot_be_accepted")
        need(row.get("confidence") is None and row.get("margin") is None,
             "missing_distribution_cannot_have_confidence_or_margin")
    else:
        need(candidate == max(range(6), key=p.__getitem__), "candidate_must_match_distribution")
        need(not accepted or state == candidate and not reasons and support[candidate], "accepted_prediction_support_mismatch")
        need(accepted or state is None, "refused_prediction_cannot_have_a_state")
        need(type(row.get("confidence")) in (int, float) and math.isclose(row["confidence"], max(p), abs_tol=1e-9),
             "confidence_distribution_mismatch")
        ranked = sorted(p)
        need(type(row.get("margin")) in (int, float) and math.isclose(row["margin"], ranked[-1]-ranked[-2], abs_tol=1e-9),
             "margin_distribution_mismatch")
    need(type(row.get("alarm")) is bool and row["alarm"] == bool(accepted and candidate > 0)
         and row.get("automatic_defender_action_authorized") is False, "prediction_alarm_or_authorization_mismatch")
    processing, receipts = _processing_times(actual_reference_receipts, expected_actual_receipts_sha256,
        identity, feature_id, window["window_id"], expected_bundle_sha256)
    resolution = _resolver(target_resolver, expected_target_resolver_sha256, identity)
    events = obs["timing"]["event_times"]
    need(events, "positive_source_event_times_required")
    occurrence = [max(e["occurred_interval_lower_epoch"] for e in events),
                  max(e["occurred_interval_upper_epoch"] for e in events)]
    proof = max(e["proof_complete_epoch"] for e in events)
    cutoff, asof = window["scheduled_decision_epoch"], window["state_asof_epoch"]
    # V3 exposes raw_receipt_epoch, but for composite native proofs it is the
    # last required raw receipt. It is not a universal original first receipt.
    timing = {"source_occurrence_interval": interval(occurrence),
        "source_first_receipt_interval": None, "proof_complete_interval": [proof, proof],
        "original_logical_input_cutoff": [cutoff, cutoff], "state_asof_interval": [asof, asof], **processing}
    if processing["actual_admitted_at_interval"] is not None:
        need(processing["actual_admitted_at_interval"][0] >= proof, "actual_admission_before_proof_availability")
    if processing["actual_computed_at_interval"] is not None:
        need(processing["actual_computed_at_interval"][0] >= cutoff, "actual_computation_before_original_input_cutoff")
    need(type(row.get("OOD")) is dict and type(row["OOD"].get("flag")) is bool,
         "explicit_runtime_OOD_status_required")
    payload = {
        "source_method_and_model_digest": {"method_id": "lab02-entity-state-positive-source-v4",
            "projection_module_sha256": runtime.MODULE_SHA, "feature_module_sha256": obs["feature_module_sha256"],
            "model_sha256": pins[0]},
        "calibration_and_policy_digest": {"calibration_sha256": pins[1], "policy_sha256": pins[2]},
        "ontology_version": ONTOLOGY,
        "entity_and_target_scope": {**_scope_binding(identity), "entity_key": row["entity_key"],
            "session_key": row["session_key"], **resolution, "cross_entity_bridge_inferred": False},
        "source_boot_and_producer_epochs": copy.deepcopy(identity["session_source_epoch"]),
        "reference_clock_domain": {"reference_clock_id": identity["reference_clock_id"],
            "run_id": identity["run_id"], "run_origin_epoch": identity["run_origin_epoch"]},
        "source_evidence_ids": {"current_event_ids": [e["event_id"] for e in events],
            "original_observation_tokens": obs["original_observation_tokens"],
            "source_window_id": window["window_id"], "source_window_canonical_sha256": sha(window),
            "projection_logical_result_sha256": projection["parent_logical_result_sha256"]},
        "state_distribution": copy.deepcopy(p),
        "state_acceptance_and_refusal_reasons": {k: copy.deepcopy(row[k]) for k in
            ("accepted", "state", "candidate_state", "alarm", "confidence", "margin", "reasons")},
        "source_support_mask": {"source_effect_admissibility_per_state": list(support),
            "statistical_per_state_support": None, "candidate_boolean_not_set_support": True,
            "q0_q1_q2_mask_means_no_additional_native_effect_prerequisite": True,
            "benign_intent_or_physical_actor_attested": False},
        "OOD_status": copy.deepcopy(row["OOD"]), "original_timing": timing,
        "observable_effects_and_configuration_versions": {
            "observed_effects": copy.deepcopy(assessment["observed_effects"]),
            "observable_activity": copy.deepcopy(assessment["observable_activity"]),
            "configuration_versions": resolution["configuration_versions"],
            "native_inventory_promoted_to_resource_acquisition": False,
            "future_operation_or_delivery_inferred": False}}
    need(set(payload) == set(REQUIRED_GROUPS), "complete_thirteen_producer_groups_required")
    return ProducedLab03EnvelopeV4({"schema_version": 4, "kind": KIND,
        "status": "diagnostic_producer_only_operational_admission_unconfigured", "payload": payload,
        "producer_TCB": {"module_sha256": _MODULE_SHA,
            "prediction_bundle_canonical_sha256": expected_bundle_sha256,
            "processing_receipts_canonical_sha256": expected_actual_receipts_sha256,
            "target_resolver_canonical_sha256": expected_target_resolver_sha256,
            "prediction_model_execution_authenticated": False,
            "caller_pins_are_not_model_or_source_attestation": True,
            "processing_receipts": receipts},
        "timing_provenance": {"occurrence_scope": "latest_current_window_positive_activity_interval",
            "proof_scope": "latest_current_activity_proof_availability_reference_epoch_not_actual_admission",
            "source_first_receipt_status": "unavailable_composite_schema_not_universal_first_receipt",
            "original_raw_receipt_epochs_diagnostic_only": [e["raw_receipt_epoch"] for e in events],
            "logical_admitted_at_epochs_diagnostic_only": [e["admitted_at_epoch"] for e in events],
            "history_effects_bound_to_sealed_projection_not_repacked_as_complete_receipt_inventory": True},
        "consumer_required_times": list(CONSUMER_TIMES),
        "missing_producer_times": [key for key, value in timing.items() if value is None],
        "operationally_admissible": False, "automatic_defender_action_authorized": False,
        "live_inference_latency_measured": False, "tau_or_age_policy_selected": False}, _authority=_TOKEN)
