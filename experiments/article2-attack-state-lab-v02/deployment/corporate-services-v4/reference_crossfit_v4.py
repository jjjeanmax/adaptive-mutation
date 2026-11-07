"""TRAIN-only leave-component-out normal preprocessing, without state fitting.

A component's own objects must not become known just because its rows were
used to build the TRAIN reference. Whole connected components are excluded
for training transforms. The final full-TRAIN reference is reserved for later
partitions. External cohort, label and component admission remain mandatory;
this numeric helper does not authenticate them or create independent groups.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import train_normal_reference_v4 as reference

KIND = "TRAIN_leave_connected_component_out_reference_recipe_v4"
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class CrossfitError(ValueError):pass


def need(value, reason):
    if not value:raise CrossfitError(reason)


def canonical(value):return reference.canonical(value)
def sha(value):return hashlib.sha256(canonical(value)).hexdigest()


def crossfit_recipe(observations, annotations, *, expected_train_digest):
    """Compute a proposed recipe; its digest must be independently reserved."""
    observations, annotations = list(observations), list(annotations)
    rows = reference._joined(observations, annotations)
    need(reference.training_digest(observations, annotations) == expected_train_digest,
         "reserved_full_TRAIN_digest_required")
    components = sorted({row["component_id"] for row in rows})
    need(len(components) >= 2, "crossfit_requires_distinct_actual_components")
    folds = []
    for component in components:
        indices = [i for i,row in enumerate(rows) if row["component_id"] != component]
        reduced = [observations[i] for i in indices]
        labels = [annotations[i] for i in indices]
        normal = [rows[i] for i in indices if rows[i]["label"] == 0]
        support = reference._support(normal)
        folds.append({"held_component_id":component,
            "held_feature_ids":sorted(row["feature_id"] for row in rows if row["component_id"] == component),
            "fitting_train_digest":reference.training_digest(reduced, labels),
            "fitting_normal_support":support, "support_eligible":reference._eligible(support)})
    return {"schema_version":4, "kind":KIND, "partition":"train",
        "full_train_digest":expected_train_digest, "module_sha256":_MODULE_SHA,
        "reference_module_sha256":reference._MODULE_SHA,
        "feature_module_sha256":reference.features._MODULE_SHA,
        "fold_unit":"externally_audited_connected_campaign_component",
        "TRAIN_own_component_in_reference":False,
        "held_out_or_TEST_payload_used":False, "folds":folds,
        "source_labels_or_independence_attested":False}


def fit_cross_component_references(observations, annotations, *, partition,
        expected_train_digest, expected_recipe_sha256, provenance,
        expected_reference_clock_id, expected_window_seconds,
        feature_names=reference.DEFAULT_NAMES, software_fixture=False):
    """Return full reference and out-of-component TRAIN transforms only."""
    need(partition == "train", "crossfit_only_accepts_TRAIN")
    observations, annotations = list(observations), list(annotations)
    recipe = crossfit_recipe(observations, annotations, expected_train_digest=expected_train_digest)
    need(type(expected_recipe_sha256) is str and sha(recipe) == expected_recipe_sha256,
         "independently_reserved_crossfit_recipe_mismatch")
    rows = reference._joined(observations, annotations)
    arguments = {"partition":"train", "provenance":provenance,
        "expected_reference_clock_id":expected_reference_clock_id,
        "expected_window_seconds":expected_window_seconds,
        "feature_names":feature_names, "software_fixture":software_fixture}
    final_reference = reference.fit_train_reference(observations, annotations,
        expected_train_digest=expected_train_digest, **arguments)
    transforms, folded_references = {}, {}
    for fold in recipe["folds"]:
        held = fold["held_component_id"]
        selected = [i for i,row in enumerate(rows) if row["component_id"] != held]
        held_indices = [i for i,row in enumerate(rows) if row["component_id"] == held]
        if not fold["support_eligible"]:
            for i in held_indices:transforms[rows[i]["feature_id"]] = {
                "feature_id":rows[i]["feature_id"],"component_id":held,"transform":None,
                "status":"unavailable", "reason":"leave_component_out_normal_support_unavailable"}
            continue
        fold_arguments = copy.deepcopy(arguments)
        fold_arguments["provenance"]["train_inventory_sha256"] = fold["fitting_train_digest"]
        fitted = reference.fit_train_reference([observations[i] for i in selected],
            [annotations[i] for i in selected], expected_train_digest=fold["fitting_train_digest"],
            **fold_arguments)
        folded_references[held] = fitted
        for i in held_indices:
            transform = reference.transform_reference(fitted, observations[i],
                public_context=annotations[i]["public_context"], allow_software_fixture=software_fixture)
            transforms[rows[i]["feature_id"]] = {"feature_id":rows[i]["feature_id"],
                "component_id":held, "status":"transformed", "reason":None,
                "transform":transform, "fitting_train_digest":fold["fitting_train_digest"]}
    need(len(transforms) == len(rows), "complete_TRAIN_transform_inventory_required")
    return {"kind":"TRAIN_cross_component_preprocessing_result_v4", "recipe":recipe,
        "recipe_sha256":expected_recipe_sha256, "full_reference":final_reference,
        "fold_references":folded_references,
        "training_transforms":[transforms[row["feature_id"]] for row in rows],
        "full_reference_used_for_TRAIN_rows":False,
        "classifier_calibration_or_policy_fitted":False,
        "source_labels_components_and_cohort_attested":False}
