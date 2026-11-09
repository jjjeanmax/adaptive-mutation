"""Explicit J TRAIN orchestration over unchanged V4 numerical primitives.

Quality selection precedes every normal reference and classifier fit. The same
public source-gap discontinuities precede memory pair counting. Original and
selected TRAIN digests and crossfit recipes are separate external reservations;
this module neither chooses them from results nor lowers any support minimum.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import entity_runtime_v4j as runtime

estimator = runtime.original_memory.estimator
memory_tools = runtime.original_memory
reference = runtime.reference
need, sha = runtime.need, runtime.sha
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_TOKEN = object()


class TrainedEntityV4j:
    """One typed classifier/memory/quality-selection training lineage."""
    __slots__ = ("_model", "_memory_raw", "_record_raw", "_authority")

    def __init__(self, model, memory, record, *, _authority=None):
        need(_authority is _TOKEN and type(model) is estimator.EntityEstimatorV4,
             "J_TRAIN_driver_or_pinned_numeric_loader_required")
        object.__setattr__(self, "_model", model)
        object.__setattr__(self, "_memory_raw", reference.canonical(memory))
        object.__setattr__(self, "_record_raw", reference.canonical(record))
        object.__setattr__(self, "_authority", _TOKEN)

    def __setattr__(self, key, value):
        raise AttributeError("sealed J training lineage is immutable")

    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == MODULE_SHA,
             "J_training_lineage_or_implementation_changed")
        value, memory = json.loads(self._record_raw), json.loads(self._memory_raw)
        artifact = self._model.artifact()
        need(value["quality_amendment_sha256"] == sha(runtime.amendment())
             and value["classifier_sha256"] == self._model.sha256 == memory["classifier_sha256"]
             and value["selected_TRAIN_inventory_sha256"] == artifact["TRAIN_inventory_sha256"]
             == memory["TRAIN_inventory_sha256"]
             and value["memory_sha256"] == sha(memory), "linked_J_TRAIN_classifier_memory_quality_required")
        return value

    def classifier(self): self.record(); return self._model
    def memory(self): self.record(); return json.loads(self._memory_raw)


def fit(projecteds, annotations, *, partition, classifier_variant,
        expected_original_TRAIN_digest, expected_selected_TRAIN_digest,
        expected_recipe_sha256_by_family, classifier_provenance, memory_provenance,
        reference_clock_id, software_fixture=False):
    """Fit only the independently reserved, source-quality eligible TRAIN set.

    CALIBRATION, POLICY and TEST are not accepted here. An insufficient memory
    candidate keeps the unchanged optimizer's unavailable status; it cannot be
    silently replaced by a fitted filter or by a smaller support requirement.
    """
    need(partition == "train", "J_training_requires_TRAIN")
    need(type(software_fixture) is bool, "explicit_software_fixture_boolean_required")
    projected, annotations = tuple(projecteds), list(annotations)
    observations, selected_annotations, selection = runtime.training_selection(projected, annotations,
        expected_original_TRAIN_digest=expected_original_TRAIN_digest)
    need(selection["original_TRAIN_inventory_sha256"] == expected_original_TRAIN_digest
         and selection["selected_TRAIN_inventory_sha256"] == expected_selected_TRAIN_digest
         == reference.training_digest(observations, selected_annotations),
         "separately_reserved_J_selected_TRAIN_inventory_required")
    model = estimator.fit(observations, selected_annotations, variant=classifier_variant,
        expected_train_digest=expected_selected_TRAIN_digest,
        expected_recipe_sha256_by_family=expected_recipe_sha256_by_family,
        provenance=classifier_provenance, reference_clock_id=reference_clock_id,
        software_fixture=software_fixture)
    artifact = model.artifact()
    need(artifact["TRAIN_inventory_sha256"] == expected_selected_TRAIN_digest,
         "J_classifier_must_fit_exact_selected_TRAIN_inventory")
    streams, stream_report = runtime.training_memory_streams(projected, annotations,
        expected_original_TRAIN_digest=expected_original_TRAIN_digest)
    need(stream_report["original_TRAIN_inventory_sha256"] == expected_original_TRAIN_digest
         and stream_report["selected_TRAIN_inventory_sha256"] == expected_selected_TRAIN_digest
         and stream_report["quality_amendment_sha256"] == selection["quality_amendment_sha256"],
         "J_classifier_and_memory_require_same_quality_selected_TRAIN_inventory")
    numeric = memory_tools.numerical.fit_memory(streams, classifier_pin=model.sha256,
        reference_prior=artifact["effective_classifier_reference_prior"], provenance=memory_provenance,
        software_fixture=artifact["software_fixture"])
    # This is a newly fitted original numerical memory artifact, explicitly
    # bound to the J observation-policy amendment. No historical artifact is
    # renamed and no numerical schema, parameter or support threshold changes.
    memory = {"schema_version": 4, "kind": "scheduled_public_entity_score_memory_v4",
        "module_sha256": memory_tools.MODULE_SHA, "classifier_sha256": model.sha256,
        "TRAIN_inventory_sha256": expected_selected_TRAIN_digest,
        "TRAIN_partition_tokens_sha256": sha(artifact["TRAIN_partition_tokens"]),
        "anchor_semantics": "original_scheduled_decision_epoch_not_raw_or_proof_receipt",
        "numeric_endpoint_candidate": numeric, "software_fixture": artifact["software_fixture"],
        "native_source_or_oracle_attested": False, "TEST_payload_or_labels_used": False,
        "observation_policy_variant": "J_public_source_gap_discontinuities_v1",
        "J_training_driver_sha256": MODULE_SHA, "J_quality_amendment_sha256": selection["quality_amendment_sha256"],
        "J_training_selection_sha256": sha(selection), "J_training_stream_report_sha256": sha(stream_report)}
    record = {"schema_version": 1, "kind": "quality_selected_entity_TRAIN_lineage_v4j",
        "module_sha256": MODULE_SHA, "quality_runtime_sha256": runtime.MODULE_SHA,
        "quality_amendment_sha256": selection["quality_amendment_sha256"],
        "original_TRAIN_inventory_sha256": expected_original_TRAIN_digest,
        "selected_TRAIN_inventory_sha256": expected_selected_TRAIN_digest,
        "selection": selection, "memory_stream_report": stream_report,
        "classifier_sha256": model.sha256, "memory_sha256": sha(memory),
        "classifier_provenance": copy.deepcopy(classifier_provenance),
        "memory_provenance": copy.deepcopy(memory_provenance),
        "software_fixture": software_fixture, "normalization_TRAIN_only": True,
        "numerical_model_features_thresholds_or_support_minima_changed": False,
        "CALIBRATION_POLICY_TEST_opened": False, "measured_accuracy_claimed": False}
    return TrainedEntityV4j(model, memory, record, _authority=_TOKEN)


def score(trained, projected, *, public_contexts, variant, allow_software_fixture=False):
    need(type(trained) is TrainedEntityV4j, "typed_J_TRAIN_lineage_required")
    trained.record()
    return runtime.score(trained.classifier(), trained.memory(), projected, public_contexts=public_contexts,
        variant=variant, allow_software_fixture=allow_software_fixture)


def predict(trained, projected, *, public_contexts, variant, calibration, policy, allow_software_fixture=False):
    need(type(trained) is TrainedEntityV4j, "typed_J_TRAIN_lineage_required")
    trained.record()
    return runtime.predict(projected, trained.classifier(), trained.memory(), public_contexts=public_contexts,
        variant=variant, calibration=calibration, policy=policy, allow_software_fixture=allow_software_fixture)
