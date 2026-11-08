"""Diagnostic wire aliases for the pinned Lab03 draft-2 consumer.

The producer capability and its original pinned runtime bundle are required.
Aliases do not repair absent processing/first-receipt clocks, statistical
support, correspondence versions or scope bridges. This is metadata handoff,
never a live-inference adapter or authorization to mutate infrastructure.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import lab03_envelope_v4 as producer

CONSUMER_REVISION = "3e4f8f88866ef13d1513ffffa858e2e877be493d"
CONSUMER_CONTRACT = "lab03-state-contract-v3-draft2"
PRODUCER_MODULE_SHA256 = "e3dba25ecc7f39e298642f278d0db7d0e24797a49bf9fc2df7e3add6dab98de7"
KIND = "diagnostic_lab03_draft2_wire_view_v4"
_TOKEN = object()
_MODULE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _scheduled_anchor_matches(row, timing):
    # The original scheduled anchor is the logical cutoff. A future producer
    # may retain an earlier state-as-of; that must never rename this anchor.
    return row.get("original_scheduled_decision_epoch") == timing["original_logical_input_cutoff"][0]


def _checked_prediction(produced, bundle):
    producer.need(type(produced) is producer.ProducedLab03EnvelopeV4,
                  "genuine_diagnostic_producer_required")
    producer.need(hashlib.sha256(Path(producer.__file__).read_bytes()).hexdigest() == PRODUCER_MODULE_SHA256,
                  "pinned_diagnostic_producer_implementation_required")
    record = produced.record()
    p = record["payload"]
    producer.need(type(bundle) is dict and producer.sha(bundle) ==
                  record["producer_TCB"]["prediction_bundle_canonical_sha256"],
                  "original_producer_checked_prediction_bundle_required")
    projection = bundle.get("projection", {})
    producer.need(bundle.get("kind") == "frozen_entity_state_and_effect_predictions_v4" and
                  projection.get("parent_logical_result_sha256") ==
                  p["source_evidence_ids"]["projection_logical_result_sha256"],
                  "original_projection_binding_required")
    scope = p["entity_and_target_scope"]
    clock = p["reference_clock_domain"]
    effects = p["observable_effects_and_configuration_versions"]
    acceptance = p["state_acceptance_and_refusal_reasons"]
    artifacts = p["calibration_and_policy_digest"]
    model = p["source_method_and_model_digest"]["model_sha256"]
    rows = []
    for row in bundle.get("predictions", []):
        if type(row) is not dict:
            continue
        identity = row.get("identity", {})
        if (row.get("feature_id") in projection.get("observation_feature_ids", []) and
            all(identity.get(k) == scope[k] for k in
                ("public_entity_id", "server_session_id", "session_source_epoch", "target_scope_id")) and
            all(identity.get(k) == clock[k] for k in ("run_id", "run_origin_epoch")) and
            identity.get("reference_clock_id") == clock["reference_clock_id"] and
            row.get("entity_key") == scope["entity_key"] and row.get("session_key") == scope["session_key"] and
            _scheduled_anchor_matches(row, p["original_timing"]) and
            row.get("model_sha256") == model and row.get("calibration_sha256") == artifacts["calibration_sha256"] and
            row.get("policy_sha256") == artifacts["policy_sha256"] and
            row.get("distribution") == p["state_distribution"] and
            all(row.get(k) == v for k, v in acceptance.items()) and
            row.get("source_evidence_support") == p["source_support_mask"]["source_effect_admissibility_per_state"] and
            row.get("observed_effects") == effects["observed_effects"] and
            row.get("observable_activity") == effects["observable_activity"] and row.get("OOD") == p["OOD_status"]):
            rows.append(row)
    producer.need(len(rows) == 1, "one_exact_producer_checked_prediction_required")
    return record, rows[0]


class DiagnosticLab03WireViewV4:
    """Immutable compatibility metadata, without model or source authority."""
    __slots__ = ("_raw", "_authority")

    def __init__(self, value, *, _authority=None):
        producer.need(_authority is _TOKEN, "wire_view_factory_required")
        object.__setattr__(self, "_raw", producer.canonical(value))
        object.__setattr__(self, "_authority", _TOKEN)

    def __setattr__(self, name, value):
        raise AttributeError("diagnostic wire view is immutable")

    def record(self):
        producer.need(self._authority is _TOKEN and
            hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == _MODULE_SHA256,
            "wire_view_or_implementation_changed")
        return json.loads(self._raw)


def produce_wire_view(produced, verified_prediction_bundle):
    """Flatten checked producer fields and add explicit draft-2 aliases.

    'Verified' here means the exact bundle already checked and pinned by the
    typed diagnostic producer. It is not independent model-execution proof.
    Consumer registry compatibility remains unverified: that consumer must
    compare the preserved entity-bound catalog/version/targets before use.
    """
    record, row = _checked_prediction(produced, verified_prediction_bundle)
    original = record["payload"]
    wire = copy.deepcopy(original)
    digest = original["calibration_and_policy_digest"]
    wire["source_method_and_model_digest"] = original["source_method_and_model_digest"]["model_sha256"]
    wire["calibration_and_policy_digest"] = {
        "calibration": digest["calibration_sha256"], "policy": digest["policy_sha256"]}
    wire["OOD_status"]["ood"] = original["OOD_status"]["flag"]
    wire["inference_mode"] = "retrospective_replay"
    # Draft 2.1 consumes these names, while retaining the producer's original
    # names and catalog binding. An explicit empty resources list is essential:
    # absent/None resources would fall back to the consumer's broader registry.
    scope = wire["entity_and_target_scope"]
    scope["resources"] = list(scope["targets"]) if scope["targets"] else []
    scope["registry_version"] = scope["resolver_version"]
    scope["source_epoch"] = copy.deepcopy(scope["session_source_epoch"])
    wire["prediction_binding"] = {k: copy.deepcopy(row[k]) for k in
        ("feature_id", "entity_key", "session_key", "model_sha256",
         "calibration_sha256", "policy_sha256", "distribution")}
    # The fixed producer does not export statistical state/quality support.
    # False is conservative unavailability, not a measured lack of support or
    # evidence of a different phase. Never substitute the native effect mask.
    wire["source_support_mask"] = False
    wire["state_support"] = {"q" + str(q): False for q in range(6)}
    wire["state_support_availability"] = {
        "status": "unavailable", "reason": "statistical_per_state_support_not_exported",
        "false_means_unestablished_not_a_measured_negative": True,
        "source_effect_admissibility_per_state": copy.deepcopy(
            original["source_support_mask"]["source_effect_admissibility_per_state"]),
        "statistical_per_state_support": None}
    wire.update(schema_version=4, kind=KIND, status="diagnostic_only_not_live_or_operational",
        consumer_revision=CONSUMER_REVISION, consumer_contract=CONSUMER_CONTRACT,
        producer_envelope_sha256=producer.sha(record), producer_module_sha256=PRODUCER_MODULE_SHA256,
        wire_module_sha256=_MODULE_SHA256, producer_TCB=copy.deepcopy(record["producer_TCB"]),
        original_source_method_and_model_digest=copy.deepcopy(original["source_method_and_model_digest"]),
        original_source_support=copy.deepcopy(original["source_support_mask"]),
        timing_provenance=copy.deepcopy(record["timing_provenance"]),
        consumer_required_times=list(producer.CONSUMER_TIMES),
        target_resolution_binding={k: copy.deepcopy(original["entity_and_target_scope"][k]) for k in
            ("public_entity_id", "server_session_id", "session_source_epoch", "target_scope_id",
             "targets", "status", "resolver_sha256", "resolver_version", "public_catalog_sha256")},
        consumer_registry_compatibility={"verified": False,
            "requires_exact_entity_scope_catalog_version_and_targets": True,
            "catalog_binding_must_be_verified_by_consumer_not_inferred_from_aliases": True,
            "scope_expansion_or_unproved_parent_child_bridge_allowed": False},
        prediction_model_execution_authenticated=False, operationally_admissible=False,
        automatic_defender_action_authorized=False, live_inference_latency_measured=False,
        tau_or_age_policy_selected=False)
    producer.need(set(wire["original_timing"]) == set(producer.PRODUCER_TIMES),
                  "consumer_times_must_not_be_added_by_wire_producer")
    return DiagnosticLab03WireViewV4(wire, _authority=_TOKEN)
