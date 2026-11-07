"""Entity classifier with TRAIN-only references and explicit selective decisions.

This numerical layer accepts sealed source-derived observations, not HTTP
claims or JSON copies of verifier reports. Label/component/context review is
an external trust input. Software fixtures never become measured artifacts.
No TEST labels are accepted by prediction. No raw ID, case, fixture, load arm,
source latency, permit or oracle phase is used as a classifier input.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import copy
import hashlib
import math
from pathlib import Path

import numpy as np
from scipy.spatial.distance import cdist
from scipy.special import softmax
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

import train_normal_reference_v4 as reference
import reference_crossfit_v4 as crossfit

KIND = "entity_selective_state_estimator_v4"
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
# These are reported quality variables, never shortcuts for phase prediction.
QUALITY_ONLY = frozenset(("latest_evidence_age_s", "latest_evidence_age_upper_s",
    "oldest_evidence_age_s", "mean_source_proof_delay_s", "latest_proof_age_s",
    "http_latency_mean_ms", "http_computed_body_mean_bytes"))
PRIMARY = tuple(n for n in reference.DEFAULT_NAMES if n not in QUALITY_ONLY and
    n != "native_command_count" and not n.endswith("new_object_count"))
# Status-derived history must leave with the direct status statistics. Actual
# LDAP subfacts remain; this does not assert independent sensors or outcomes.
STATUS_INFORMATION = frozenset(("status_entropy_bits", "http_status_2xx_fraction",
    "http_status_4xx_fraction", "http_status_5xx_fraction", "http_status_401_fraction",
    "http_status_403_fraction", "http_status_404_fraction", "api_recent_404_object_diversity"))
FEATURE_SELECTION_VERSION = "lab02-v4-status-information-ablation-v2"
VARIANTS = ("corrected_entity_raw", "corrected_entity_without_status", "corrected_entity_without_chain_history")
METHOD_PROFILE=Path(__file__).resolve().parents[2]/"config/entity_method_v4.json"
METHOD_SHA="a9c1265caa08228b32f44a4ff50c01b367bf33ef9b8f39a3938041c8c407a57b"
_TOKEN = object()


class EstimatorError(ValueError):pass


def need(value, reason):
    if not value:raise EstimatorError(reason)


def sha(value):return reference.sha(value)


def method_profile():
    raw=METHOD_PROFILE.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==METHOD_SHA,"prospective_V4_method_profile_changed")
    return __import__("json").loads(raw)


def feature_names(variant):
    need(variant in VARIANTS, "reserved_V4_classifier_variant_required")
    method_profile()
    if variant==VARIANTS[1]:return tuple(n for n in PRIMARY if n not in STATUS_INFORMATION)
    if variant==VARIANTS[2]:return tuple(n for n in PRIMARY if n not in reference.features.NATIVE_EFFECT_NAMES)
    return PRIMARY


def vector(transform, names):
    """Values, missingness, normal deviations and their distinct availability."""
    result = []
    for name in names:
        # A column unavailable throughout this fitting fold has no median.
        # Zero is only an algebraic placeholder with availability=0, never an
        # assertion of an observed zero or a benign normal value.
        filled = transform["TRAIN_median_filled_values"][name]
        result.extend((0. if filled is None else filled,
            transform["availability"][name], transform["deviations"][name] or 0.,
            transform["deviation_available"][name]))
    result.extend((float(transform["selected_profile"] is not None),
        float(transform["context_fallback_used"])))
    need(all(type(v) in (int, float) and math.isfinite(v) for v in result),
         "finite_TRAIN_transformed_features_required")
    return result


def observation_key(row):
    ident = row["identity"]
    return sha([ident["source_family"],ident["session_source_epoch"],
        ident["public_entity_id"],ident["server_session_id"],ident["target_scope_id"],
        ident["reference_clock_id"],ident["run_origin_epoch"]])


def support(rows, labels, components):
    return {"samples":len(rows),"groups":len(set(components)),
        "samples_per_state":{"q"+str(q):labels.count(q) for q in range(6)},
        "groups_per_state":{"q"+str(q):len({g for g,y in zip(components,labels) if y == q})
            for q in range(6)}}


class EntityEstimatorV4:
    """Immutable coefficients/references, with a fresh score per proven window."""
    def __init__(self, payload, references, *, _authority=None):
        need(_authority is _TOKEN, "fit_or_pinned_numeric_loader_required")
        self._raw = reference.canonical(payload)
        self._references = dict(references)
        self._pin = hashlib.sha256(self._raw).hexdigest()

    def artifact(self):
        method_profile()
        need(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == MODULE_SHA,
             "estimator_implementation_changed")
        return __import__("json").loads(self._raw)

    @property
    def sha256(self):return self._pin

    def score(self, observation, *, public_context, allow_software_fixture=False):
        need(type(observation) is reference.ReferenceObservationV4,
             "genuine_source_feature_observation_required")
        artifact,row = self.artifact(),observation.record()
        need(not artifact["software_fixture"] or allow_software_fixture is True,
             "software_model_cannot_be_measured")
        need(row["feature_module_sha256"] == artifact["feature_module_sha256"],
             "model_feature_contract_mismatch")
        family = row["identity"]["source_family"]
        reasons = []
        if family not in self._references:
            return {"kind":KIND,"feature_id":row["feature_id"],"entity_key":observation_key(row),
                "source_window_id":row["source_window_id"],"source_window_canonical_sha256":row["source_window_canonical_sha256"],
                "session_key":row["support_session_id"],
                "identity":row["identity"],"final_uncalibrated_distribution":None,
                "model_sha256":self.sha256,"quality":row["quality"],"timing":row["timing"],
                "TRAIN_partition_tokens_sha256":sha(artifact["TRAIN_partition_tokens"]),
                "original_observation_tokens":row["original_observation_tokens"],
                "normal_reference_profile":None,
                "candidate_state":None,"applicable":False,"reasons":["source_family_not_in_TRAIN"],
                "source_labels_or_physical_actor_attested":False}
        transformed = reference.transform_reference(self._references[family],observation,
            public_context=public_context,allow_software_fixture=allow_software_fixture)
        x = np.asarray(vector(transformed,artifact["feature_names"]),dtype=float)
        x = (x-np.asarray(artifact["scaler"]["mean"]))/np.asarray(artifact["scaler"]["scale"])
        logits = np.asarray(artifact["coefficients"])@x+np.asarray(artifact["intercepts"])
        probabilities = softmax(logits)
        candidate = int(probabilities.argmax())
        nearest = float(cdist(x[None,:],np.asarray(artifact["ood"]["vectors"])).min())
        threshold = artifact["ood"]["threshold"]
        if threshold is None:reasons.append("ood_independent_TRAIN_support_unavailable")
        elif nearest > threshold:reasons.append("ood_TRAIN_neighbour_distance")
        if transformed["selected_profile"] is None:reasons.append("normal_reference_context_support_unavailable")
        age = row["numeric_features"]["latest_evidence_age_upper_s"]
        if age is None or age > artifact["max_latest_evidence_age_upper_s"]:
            reasons.append("latest_evidence_age_outside_reserved_limit")
        need(age is None or age >= 0,"future_evidence_cannot_be_scored")
        if artifact["family_state_support"][family][str(candidate)] < (1 if artifact["software_fixture"] else 5):
            reasons.append("candidate_state_source_family_TRAIN_support_unavailable")
        return {"kind":KIND,"feature_id":row["feature_id"],"entity_key":observation_key(row),
            "source_window_id":row["source_window_id"],"source_window_canonical_sha256":row["source_window_canonical_sha256"],
            "session_key":row["support_session_id"],
            "identity":row["identity"],"model_sha256":self.sha256,
            "TRAIN_partition_tokens_sha256":sha(artifact["TRAIN_partition_tokens"]),
            "original_observation_tokens":row["original_observation_tokens"],
            "final_uncalibrated_distribution":probabilities.tolist(),"candidate_state":candidate,
            "applicable":not reasons,"reasons":reasons,"ood_distance":nearest,"ood_threshold":threshold,
            "latest_evidence_age_upper_s":age,"quality":row["quality"],"timing":row["timing"],
            "normal_reference_profile":transformed["selected_profile"],
            "context_fallback_used":transformed["context_fallback_used"],
            "source_labels_or_physical_actor_attested":False,"TEST_labels_used":False,
            "model_or_normal_profile_updated":False}


def fit(observations, annotations, *, variant, expected_train_digest,
        expected_recipe_sha256_by_family, provenance, reference_clock_id,
        software_fixture=False, max_latest_evidence_age_upper_s=10.):
    """Fit a pooled six-state model with separate source-family normal profiles.

    Every TRAIN vector uses a normal reference excluding its actual connected
    component. The final all-TRAIN normal profile is used only for later parts.
    Calibration and POLICY remain unavailable until their own held-out stages.
    """
    observations,annotations = list(observations),list(annotations)
    names = feature_names(variant)
    rows = reference._joined(observations,annotations)
    need(reference.training_digest(observations,annotations) == expected_train_digest,
         "externally_reserved_full_TRAIN_inventory_required")
    need(type(software_fixture) is bool,"explicit_software_fixture_boolean_required")
    need(type(max_latest_evidence_age_upper_s) in(int,float) and
         max_latest_evidence_age_upper_s == 10.,"prospective_ten_second_quality_limit_required")
    need(type(provenance) is dict and set(provenance) == {"label_evidence_inventory_sha256",
         "component_inventory_sha256","public_context_enrollment_sha256"} and all(
         reference._digest(v) for v in provenance.values()),"independent_TRAIN_provenance_pins_required")
    families = sorted({row["identity"]["source_family"] for row in rows})
    need(set(expected_recipe_sha256_by_family) == set(families),"complete_reserved_crossfit_inventory_required")
    fitted_references,transforms,recipe_pins = {},{},{}
    for family in families:
        indices = [i for i,row in enumerate(rows) if row["identity"]["source_family"] == family]
        obs,ann = [observations[i] for i in indices],[annotations[i] for i in indices]
        digest = reference.training_digest(obs,ann)
        fitted = crossfit.fit_cross_component_references(obs,ann,partition="train",
            expected_train_digest=digest,expected_recipe_sha256=expected_recipe_sha256_by_family[family],
            provenance={"kind":"external_TRAIN_label_component_provenance_v4",
                "train_inventory_sha256":digest,**provenance},
            expected_reference_clock_id=reference_clock_id,expected_window_seconds=2.,
            feature_names=names,software_fixture=software_fixture)
        fitted_references[family] = fitted["full_reference"]
        for result in fitted["training_transforms"]:
            need(result["status"] == "transformed","TRAIN_cross_component_normal_support_unavailable")
            transforms[result["feature_id"]] = result["transform"]
        recipe_pins[family] = fitted["recipe_sha256"]
    known = [row for row in rows if row["label"] is not None]
    labels,groups = [r["label"] for r in known],[r["component_id"] for r in known]
    count = support(known,labels,groups)
    need(set(labels) == set(range(6)),"all_six_TRAIN_states_required")
    need(software_fixture or (count["samples"] >= 120 and count["groups"] >= 30 and
         min(count["groups_per_state"].values()) >= 5),"actual_TRAIN_state_component_support_unavailable")
    matrix = np.asarray([vector(transforms[r["feature_id"]],names) for r in known],dtype=float)
    scaler = StandardScaler().fit(matrix)
    scaled = scaler.transform(matrix)
    model = LogisticRegression(C=1.,class_weight="balanced",random_state=17,max_iter=2000).fit(scaled,labels)
    need(model.n_iter_.max() < 2000,"classifier_did_not_converge_in_frozen_iterations")
    distances = []
    for start in range(0,len(known),256):
        block = cdist(scaled[start:start+256],scaled)
        for offset,d in enumerate(block):
            allowed = np.asarray([g != groups[start+offset] for g in groups])
            if allowed.any():distances.append(float(d[allowed].min()))
    threshold = float(np.quantile(distances,.99)) if len(distances) == len(known) else None
    family_support = {family:{str(q):len({r["component_id"] for r in known
        if r["label"] == q and r["identity"]["source_family"] == family}) for q in range(6)} for family in families}
    payload = {"schema_version":4,"kind":KIND,"variant":variant,"software_fixture":software_fixture,
        "module_sha256":MODULE_SHA,"feature_module_sha256":reference.features._MODULE_SHA,
        "method_profile_raw_sha256":METHOD_SHA,
        "feature_selection_version":FEATURE_SELECTION_VERSION,
        "reference_module_sha256":reference._MODULE_SHA,"feature_names":list(names),
        "TRAIN_inventory_sha256":expected_train_digest,"reference_recipe_sha256_by_family":recipe_pins,
        "provenance":copy.deepcopy(provenance),"train_support":count,"unknown_TRAIN_rows":len(rows)-len(known),
        "TRAIN_partition_tokens":{"features":sorted(r["feature_id"]for r in rows),
            "sessions":sorted({r["support_session_id"]for r in rows}),
            "observations":sorted({v for r in rows for v in r["original_observation_tokens"]}),
            "components":sorted({sha(r["component_id"])for r in rows})},
        "family_state_support":family_support,"classifier":{"C":1.,"class_weight":"balanced",
            "random_state":17,"max_iter":2000,"classes":model.classes_.tolist()},
        "effective_classifier_reference_prior":[1/6]*6,"class_prior_division_applied":False,
        "unavailable_column_encoding":"zero_placeholder_with_separate_zero_availability_not_observed_zero",
        "scaler":{"mean":scaler.mean_.tolist(),"scale":scaler.scale_.tolist()},
        "coefficients":model.coef_.tolist(),"intercepts":model.intercept_.tolist(),
        "ood":{"kind":"TRAIN_leave_actual_component_out_nearest_neighbour_heuristic",
            "quantile":.99,"threshold":threshold,"vectors":scaled.tolist(),
            "groups":groups,"certified_domain_support":False},
        "max_latest_evidence_age_upper_s":max_latest_evidence_age_upper_s,
        "calibration":None,"policy":None,"source_and_oracle_review_attested":False,
        "measured_accuracy_claimed":False,"TEST_payload_or_labels_used":False}
    return EntityEstimatorV4(payload,fitted_references,_authority=_TOKEN)


def save_numeric(model):
    """Portable JSON coefficients; no pickle, executable deserialization or secrets."""
    need(type(model) is EntityEstimatorV4,"typed_fitted_estimator_required")
    refs = {}
    for family,fitted in model._references.items():
        raw = reference.serialize_reference(fitted)
        refs[family] = {"raw":raw.decode("utf-8"),"raw_sha256":hashlib.sha256(raw).hexdigest(),
            "canonical_sha256":sha(fitted.record())}
    value = {"model":model.artifact(),"model_sha256":model.sha256,"references":refs}
    return reference.canonical(value)+b"\n"


def load_numeric(raw, *, expected_raw_sha256, allow_software_fixture=False):
    need(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == expected_raw_sha256,
         "independently_pinned_numeric_artifact_required")
    need(len(raw) <= 128*1024*1024,"bounded_numeric_model_artifact_required")
    value = __import__("json").loads(raw)
    need(type(value) is dict and set(value) == {"model","model_sha256","references"},"closed_numeric_bundle_required")
    payload = value["model"]
    need(payload["kind"] == KIND and payload["schema_version"] == 4 and sha(payload) == value["model_sha256"] and
         payload["method_profile_raw_sha256"]==METHOD_SHA and
         payload.get("feature_selection_version")==FEATURE_SELECTION_VERSION and
         payload["module_sha256"] == MODULE_SHA and payload["feature_module_sha256"] == reference.features._MODULE_SHA and
         payload["reference_module_sha256"] == reference._MODULE_SHA,"numeric_implementation_or_model_pin_mismatch")
    need(not payload["software_fixture"] or allow_software_fixture is True,"software_model_cannot_be_measured")
    names = feature_names(payload["variant"])
    width = len(names)*4+2
    need(payload["feature_names"] == list(names) and payload["classifier"] == {"C":1.,"class_weight":"balanced",
         "random_state":17,"max_iter":2000,"classes":list(range(6))},"frozen_classifier_contract_required")
    for key,shape in (("coefficients",(6,width)),("intercepts",(6,))):
        matrix = np.asarray(payload[key],dtype=float)
        need(matrix.shape == shape and np.isfinite(matrix).all(),"finite_expected_model_dimensions_required")
    scale = np.asarray(payload["scaler"]["scale"],dtype=float)
    mean = np.asarray(payload["scaler"]["mean"],dtype=float)
    need(scale.shape == mean.shape == (width,) and np.isfinite(scale).all() and np.isfinite(mean).all() and
         (scale > 0).all(),"positive_finite_scaler_required")
    need(set(value["references"]) == set(payload["family_state_support"]),"complete_source_family_references_required")
    refs = {family:reference.load_reference_artifact(item["raw"].encode("utf-8"),
        expected_raw_sha256=item["raw_sha256"],expected_canonical_sha256=item["canonical_sha256"],
        allow_software_fixture=allow_software_fixture) for family,item in value["references"].items()}
    return EntityEstimatorV4(payload,refs,_authority=_TOKEN)
