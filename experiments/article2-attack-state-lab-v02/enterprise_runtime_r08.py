"""Label-free r08 research runtime, separate from the frozen r07 deployment.

This composes protected input admission, contextual features, an optional
elapsed-time prior, final-score calibration and full applicability. It is not
a newly validated model. No coverage, q0, probability or outcome is invented
when one component is unavailable. The two variants share one classifier.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from contextual_baseline import ContextualBaselineModel
from elapsed_state_filter import ElapsedStateFilter, describe_observed_transition, temporal_policy
from elapsed_history import history_policy
from enterprise_features_r08 import (FEATURE_NAMES, FEATURE_SCHEMA_ID, RAW_FEATURE_NAMES,
                                     baseline_policy, contextualize, prepare_features)
from enterprise_inputs_r08 import (AdmittedEnterpriseBatch, PROTOCOL_SHA256,
                                   evidence_applicability, load_protocol)
from probability_calibration import (apply_temperature, assess_prediction,
                                     _policy_artifact, _temperature_artifact)
from state_estimator import SupervisedStateEstimator

KIND = "r08_context_elapsed_research_candidate"
VARIANTS = ("contextual_history_no_filter", "contextual_history_elapsed_filter")


def canonical_sha256(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def _requirements(protocol):
    calibration = {key: copy.deepcopy(protocol["calibration_policy"][key]) for key in
                   ("temperature_bounds", "min_samples", "min_groups", "min_groups_per_state")}
    policy = {key: protocol["decision_policy"][key] for key in
              ("min_samples", "min_groups", "min_accepted_groups", "max_selective_risk", "min_coverage", "max_fpr")}
    return calibration, policy


def score_source_sha256(bundle, variant):
    """Bind calibration to the actual fitted scoring path, not just protocol."""
    if variant not in VARIANTS:
        raise ValueError("known research score variant required")
    model = bundle["classifier"]
    classifier, scaler = model.model[-1], model.model[0]
    state = {"feature_names": list(model.feature_names), "classifier_type": "balanced_multinomial_logistic_regression",
        "pipeline_steps": [{"name": name, "type": type(step).__module__+"."+type(step).__qualname__, "parameters": step.get_params(deep=False)}
                           for name, step in model.model.steps],
        "C": classifier.C, "random_state": classifier.random_state, "class_weight": classifier.class_weight,
        "classes": classifier.classes_.tolist(), "coef": classifier.coef_.tolist(),
        "intercept": classifier.intercept_.tolist(), "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(), "scaler_var": scaler.var_.tolist()}
    return canonical_sha256({"protocol_sha256": bundle["protocol_sha256"], "variant": variant,
        "feature_schema_id": bundle["feature_schema_id"], "classifier": state,
        "baseline": bundle["baseline"], "temporal": bundle["temporal"] if variant == VARIANTS[1] else None})


def validate_bundle(bundle, *, allow_software_fixture=False):
    """Fixtures remain explicitly ineligible for measured/deployment reporting."""
    protocol = load_protocol()
    required = {"schema_version", "kind", "protocol_sha256", "feature_schema_id", "feature_names",
                "baseline", "classifier", "temporal", "variants", "provenance", "software_fixture"}
    if (not isinstance(bundle, dict) or set(bundle) != required or type(bundle["schema_version"]) is not int
            or bundle["schema_version"] != 1 or bundle["kind"] != KIND
            or bundle["protocol_sha256"] != PROTOCOL_SHA256 or bundle["feature_schema_id"] != FEATURE_SCHEMA_ID
            or tuple(bundle["feature_names"]) != FEATURE_NAMES or type(bundle["software_fixture"]) is not bool):
        raise ValueError("matching complete r08 research bundle required")
    fixture = bundle["software_fixture"]
    if fixture and not allow_software_fixture:
        raise ValueError("software fixture cannot be used as a measured research model")
    baseline = ContextualBaselineModel.from_dict(bundle["baseline"])
    if baseline.protocol_sha256 != PROTOCOL_SHA256 or tuple(baseline.feature_names) != RAW_FEATURE_NAMES:
        raise ValueError("matching contextual baseline required")
    if not fixture and baseline.policy != baseline_policy(protocol):
        raise ValueError("baseline support differs from the frozen research protocol")
    model = bundle["classifier"]
    reference = SupervisedStateEstimator(FEATURE_NAMES, random_state=17, C=1.0)
    if (type(model) is not SupervisedStateEstimator or type(model.model) is not Pipeline
            or len(model.model.steps) != 2 or type(model.model[0]) is not StandardScaler or type(model.model[-1]) is not LogisticRegression
            or [name for name, _ in model.model.steps] != [name for name, _ in reference.model.steps]
            or model.model[0].get_params(deep=False) != reference.model[0].get_params(deep=False)
            or model.model[-1].get_params(deep=False) != reference.model[-1].get_params(deep=False)
            or tuple(model.feature_names) != FEATURE_NAMES
            or model.fitted_ is not True or model.model[-1].class_weight != "balanced"
            or list(model.model[-1].classes_) != list(range(6))
            or model.model[-1].C != 1.0 or model.model[-1].random_state != 17):
        raise ValueError("shared fitted six-state preregistered classifier required")
    if not isinstance(bundle["provenance"], dict) or not bundle["provenance"]:
        raise ValueError("training/partition/source provenance required")
    if not isinstance(bundle["variants"], dict) or set(bundle["variants"]) != set(VARIANTS):
        raise ValueError("both matched research variants must remain accounted")
    cal_req, policy_req = _requirements(protocol)
    for name, variant in bundle["variants"].items():
        if not isinstance(variant, dict) or set(variant) != {"calibration", "policy", "status"}:
            raise ValueError("closed per-variant final-score calibration and policy required")
        calibration, policy = variant["calibration"], variant["policy"]
        if calibration is not None:
            _temperature_artifact(calibration, PROTOCOL_SHA256)
            if calibration.get("score_source_sha256") != score_source_sha256(bundle, name):
                raise ValueError("calibration belongs to another model, baseline or score variant")
            if not fixture and calibration["requirements"] != cal_req:
                raise ValueError("calibration support differs from the frozen protocol")
        if policy is not None:
            if calibration is None:
                raise ValueError("policy cannot exist without its linked calibration artifact")
            _policy_artifact(policy, calibration, PROTOCOL_SHA256)
            if not fixture and policy["requirements"] != policy_req:
                raise ValueError("policy constraints differ from the frozen protocol")
        status = ("selected_research_candidate" if calibration is not None and calibration["status"] == "fitted"
                  and policy is not None and policy["status"] == "selected" else "unavailable_or_unselected")
        if variant["status"] != status:
            raise ValueError("variant status does not match its actual calibration/policy")
    temporal = bundle["temporal"]
    if temporal is not None and not fixture and (
            temporal.get("temporal_policy") != temporal_policy(protocol)
            or temporal.get("history_policy") != history_policy(protocol)):
        raise ValueError("temporal/history support differs from the frozen research protocol")
    if temporal is not None and temporal.get("status") == "fitted_train_candidate":
        ElapsedStateFilter.from_artifact(temporal, protocol_sha256=PROTOCOL_SHA256)
    elif temporal is not None and (temporal.get("status") not in {"refused_insufficient_train_support", "refused_state_path_not_independently_confirmed"}
                                  or temporal.get("protocol_sha256") != PROTOCOL_SHA256 or temporal.get("Q") is not None):
        raise ValueError("unknown temporal fit/refusal artifact")
    if temporal is not None and temporal.get("artifact_sha256") != canonical_sha256({key: value for key, value in temporal.items() if key != "artifact_sha256"}):
        raise ValueError("temporal fit/refusal artifact checksum mismatch")
    return baseline


def _coverage(batch, decision_times, admission):
    if admission is None:
        return ["unobserved"]*len(batch.records), {"status": "not_supplied", "complete_intervals_claimed": False}
    # A caller-provided list/flag is deliberately not an admission factory.
    from coverage_evidence_r08 import AdmittedCoverage
    if not isinstance(admission, AdmittedCoverage):
        raise ValueError("independently admitted monitor coverage required")
    from enterprise_context import NativeOutcomeHistory
    receipts = [NativeOutcomeHistory.received_cutoff(row) for row in batch.records]
    values = admission.statuses_for(batch, receipts)
    return values, {"status": "independent_monitor_admission", "snapshot_sha256": admission.snapshot_sha256,
                    "complete_intervals_claimed": any(x != "unobserved" for x in values),
                    "coverage_clock": "original_first_receipt_model_asof",
                    "per_window": admission.diagnostics_for(batch, receipts)}


def score_candidate(batch, bundle, *, variant=VARIANTS[0], decision_times=None,
                    coverage_admission=None, allow_software_fixture=False):
    """Produce final UNCALIBRATED scores for calibration or policy/runtime.

    Filtering consumes raw model emissions only. Temperature-transformed values
    must never be fed back into its prior. Calls are independent replay episodes;
    carrying state across separate calls is not implemented or claimed here.
    """
    if not isinstance(batch, AdmittedEnterpriseBatch):
        raise ValueError("admitted source batch required before model inference")
    if variant not in VARIANTS:
        raise ValueError("unknown matched research variant")
    baseline = validate_bundle(bundle, allow_software_fixture=allow_software_fixture)
    records = batch.normalized_records()
    from enterprise_context import NativeOutcomeHistory
    times = ([NativeOutcomeHistory.received_cutoff(row) for row in records]
             if decision_times is None else list(decision_times))
    if len(times) != len(records):
        raise ValueError("one decision timestamp per source window required")
    coverage, coverage_diagnostics = _coverage(batch, times, coverage_admission)
    features = contextualize(prepare_features(batch, interval_coverage=coverage, decision_times=times), baseline)
    raw = [None]*len(features)
    available = [i for i, row in enumerate(features) if row["model_features"] is not None]
    if available:
        matrix = np.asarray([[features[i]["model_features"][name] for name in FEATURE_NAMES] for i in available])
        probabilities = bundle["classifier"].predict_proba(matrix)
        if probabilities.shape != (len(available), 6) or not np.isfinite(probabilities).all():
            raise ValueError("invalid trained state model output")
        for i, value in zip(available, probabilities):raw[i] = value.tolist()
    final, temporal_diagnostics = copy.deepcopy(raw), [None]*len(raw)
    temporal_unavailable = False
    if variant == VARIANTS[1]:
        artifact = bundle["temporal"]
        if artifact is None or artifact["status"] != "fitted_train_candidate":
            final = [None]*len(raw);temporal_unavailable = True
        else:
            filters = {}
            for i in sorted(range(len(features)), key=lambda j: (features[j]["run_start_epoch"], features[j]["model_asof_s"], records[j]["family_id"], records[j]["window_index"])):
                row = features[i];clock = (row["clock_domain"], row["run_start_epoch"])
                if clock not in filters:
                    filters[clock] = ElapsedStateFilter.from_artifact(artifact, protocol_sha256=PROTOCOL_SHA256)
                update = filters[clock].update(records[i]["family_id"], raw[i], receipt_time_s=row["model_asof_s"], coverage=coverage[i])
                final[i] = update["distribution"];temporal_diagnostics[i] = update
    gates = evidence_applicability(batch, final, decision_times=times)
    outputs = []
    for i, row in enumerate(features):
        reasons = list(row["model_reasons"]) + gates[i]["reasons"]
        if temporal_unavailable:reasons.append("elapsed_train_support_unavailable")
        reasons = sorted(set(reasons))
        outputs.append({"family_id": row["family_id"], "window_index": row["window_index"],
            "clock_domain": row["clock_domain"], "run_start_epoch": row["run_start_epoch"],
            "first_receipt_s": NativeOutcomeHistory.received_cutoff(records[i]), "model_asof_s": row["model_asof_s"], "decision_time_s": times[i],
            "raw_distribution": raw[i], "final_uncalibrated_distribution": final[i],
            "model_applicable": bool(row["model_applicable"] and gates[i]["applicable"] and not temporal_unavailable),
            "applicability_reasons": reasons, "context": row["context"], "context_support": row["baseline"],
            "coverage": coverage[i], "history_diagnostics": row["history_diagnostics"],
            "temporal_diagnostics": temporal_diagnostics[i], "evidence": gates[i]})
    return {"kind": KIND, "variant": variant, "protocol_sha256": PROTOCOL_SHA256,
        "feature_schema_id": FEATURE_SCHEMA_ID, "software_fixture": bundle["software_fixture"],
        "coverage_diagnostics": coverage_diagnostics, "results": outputs,
        "ground_truth_used": False, "model_fitted": False, "state_accepted": False,
        "scope": "Independent source capsule replay; not live streaming inference or measured deployment latency."}


def evaluate_batch(batch, bundle, *, variant=VARIANTS[0], decision_times=None,
                   coverage_admission=None, allow_software_fixture=False):
    """Calibrate FINAL scores, then apply the independently selected full policy."""
    scored = score_candidate(batch, bundle, variant=variant, decision_times=decision_times,
        coverage_admission=coverage_admission, allow_software_fixture=allow_software_fixture)
    configuration = bundle["variants"][variant]
    calibration, policy = configuration["calibration"], configuration["policy"]
    previous = {}
    for row in sorted(scored["results"], key=lambda x: (x["run_start_epoch"], x["model_asof_s"], x["family_id"], x["window_index"])):
        final = row["final_uncalibrated_distribution"]
        calibrated = (apply_temperature(np.log(np.maximum([final], 1e-12)), calibration,
                      protocol_sha256=PROTOCOL_SHA256)[0].tolist()
                      if final is not None and calibration is not None and calibration["status"] == "fitted" else None)
        reasons = list(row["applicability_reasons"])
        if calibration is None or calibration["status"] != "fitted":reasons.append("temperature_calibration_not_fitted")
        if policy is None or policy["status"] != "selected":reasons.append("selective_policy_not_selected")
        if calibrated is None:reasons.append("calibrated_probabilities_unavailable")
        if calibration is not None and policy is not None:
            decision = assess_prediction(calibrated, policy, applicable=not reasons,
                calibration_artifact=calibration, protocol_sha256=PROTOCOL_SHA256,
                applicability_reasons=sorted(set(reasons)))
        else:
            decision = {"decision": "abstain", "predicted_state": None,
                "candidate_state": int(np.argmax(final)) if final is not None else None,
                "confidence": None, "margin": None, "attack_score": None, "attack_threshold": None,
                "attack_detected": False, "reasons": sorted(set(reasons)),
                "calibration_status": calibration["status"] if calibration is not None else "unavailable",
                "policy_status": policy["status"] if policy is not None else "unavailable"}
        row["calibrated_distribution"] = calibrated
        row["decision"] = decision
        key = (row["clock_domain"], row["run_start_epoch"], row["family_id"])
        current = {"entity_key": row["family_id"], "receipt_time_s": row["model_asof_s"],
            "accepted_state": decision["predicted_state"], "evidence_admitted": row["model_applicable"]}
        row["transition"] = describe_observed_transition(previous.get(key), current, coverage=row["coverage"])
        previous[key] = current
    scored["state_accepted"] = any(row["decision"]["decision"] == "accepted" for row in scored["results"])
    scored["unknown_windows_retained"] = True
    return scored
