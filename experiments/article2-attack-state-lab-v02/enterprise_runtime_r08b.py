"""Prospective r08b entity runtime; five matched controls, no fabricated state.

This is causal source-capsule replay. It does not measure live decision latency
or establish physical attacker identity, complete coverage or production merit.
"""
from __future__ import annotations

from collections import defaultdict
import copy
import hashlib
import math
from pathlib import Path
from fractions import Fraction

import numpy as np
from scipy.spatial.distance import cdist
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

import enterprise_features_r08b as features
from enterprise_inputs_r08 import AdmittedEnterpriseBatch, evidence_applicability
import label_memory_r08a as numeric_memory
from probability_calibration import apply_temperature, assess_prediction, _temperature_artifact, _policy_artifact
import probability_calibration as calibration_tools

PROTOCOL_SHA256 = features.PROTOCOL_SHA256
KIND = "public_entity_state_estimator_r08b"
VARIANTS = tuple(features.load_protocol()["model_policy"]["variants"])
CLASSIFIERS = ("legacy", "corrected_no_action", "corrected_action")
ACTION_ONLY = "action_only"
CONTROLS_SHA256 = "7cce373b912c5f40af0d9ac5a0edd98146e780d1fe055115f1479e0b71519cd3"
MATCHED_KIND = "POLICY_exact_coverage_diagnostic_r08b"
NO_ACTION_MEMORY = "entity_corrected_no_action_elapsed_memory"
ALL_VARIANTS = VARIANTS+(NO_ACTION_MEMORY,)
POLICY_MIN_GROUPS_PER_STATE = 5
ACTION_ONLY_NAMES = features.ACTION_NAMES+tuple("available__"+n for n in features.ACTION_NAMES)+("ledger_available",)
_CLASSIFIER_FOR = dict(zip(VARIANTS, ("legacy", "corrected_no_action", "corrected_action", "corrected_action", "corrected_action")))
_CLASSIFIER_FOR[NO_ACTION_MEMORY]="corrected_no_action"


def canonical_sha256(value):return features.sha(value)


def load_controls():
    raw=(Path(__file__).parent/"config/enterprise_research_r08b_controls.json").read_bytes().decode("utf-8").replace("\r\n","\n").encode()
    if b"\r"in raw or hashlib.sha256(raw).hexdigest()!=CONTROLS_SHA256:raise ValueError("independently frozen additive r08b controls required")
    value=__import__("json").loads(raw)
    if value["kind"]!="additive_enterprise_state_controls_r08b"or value["parent_protocol_sha256"]!=PROTOCOL_SHA256 or value["additional_variant"]["name"]!=NO_ACTION_MEMORY:
        raise ValueError("additive controls cannot replace parent five-variant contract")
    return value


def empty_supplemental(memory=None):
    targets=load_controls()["matched_operating_points"]["policy_coverage_targets"]
    return {"protocol_sha256":CONTROLS_SHA256,"parent_protocol_sha256":PROTOCOL_SHA256,
        "variants":{NO_ACTION_MEMORY:{"memory":memory,"calibration":None,"policy":None,"status":"unavailable_or_unselected"}},
        "operating_points":{v:{str(t):None for t in targets}for v in ALL_VARIANTS+(ACTION_ONLY,)}}


def configuration(bundle,variant):
    if variant==ACTION_ONLY:return bundle["diagnostics"][ACTION_ONLY]
    if variant==NO_ACTION_MEMORY:return bundle["supplemental"]["variants"][variant]
    return bundle["variants"][variant]


def _nearest_distances(matrix,reference):
    """Exact nearest-reference distances without materializing Nscore*Ntrain."""
    matrix=np.asarray(matrix);reference=np.asarray(reference)
    return np.concatenate([cdist(matrix[i:i+256],reference).min(axis=1)for i in range(0,len(matrix),256)])if len(matrix)else np.empty(0)


def target_count(target,n):
    value=Fraction(str(target));return (value.numerator*n+value.denominator-1)//value.denominator


def _require_policy_state_support(support):
    counts=support.get("groups_per_state",{})
    if any(type(counts.get("q"+str(q)))is not int or counts["q"+str(q)]<POLICY_MIN_GROUPS_PER_STATE for q in range(6)):
        raise ValueError("B POLICY requires five actual components per q0-q5 state")


def validate_matched_point(point,calibration,target):
    if type(target)not in(int,float)or target not in load_controls()["matched_operating_points"]["policy_coverage_targets"]:
        raise ValueError("frozen diagnostic coverage target required")
    required={"schema_version","kind","protocol_sha256","controls_sha256","partition","coverage_target","target_count","one_window_resolution",
        "deployable","status","reason","support_record","rule","metrics"}
    if (not isinstance(point,dict)or set(point)!=required or point["schema_version"]!=1 or point["kind"]!=MATCHED_KIND
            or point["protocol_sha256"]!=PROTOCOL_SHA256 or point["controls_sha256"]!=CONTROLS_SHA256 or point["partition"]!="policy"
            or point["coverage_target"]!=target or point["deployable"]is not False):raise ValueError("strict nondeployment POLICY-only coverage diagnostic required")
    _temperature_artifact(calibration,PROTOCOL_SHA256)
    record=point["support_record"];_policy_artifact(record,calibration,PROTOCOL_SHA256)
    _,requirements=_requirements();requirements={**requirements,"min_coverage":target}
    if record["requirements"]!=requirements or record["status"]=="selected"or record["rule"]is not None:
        raise ValueError("matched support record cannot impersonate an operational selected policy")
    n=record["support"]["samples"];k=target_count(target,n)
    if type(point["target_count"])is not int or point["target_count"]!=k or type(point["one_window_resolution"])not in(int,float)or point["one_window_resolution"]!=1/n:
        raise ValueError("coverage target integer resolution mismatch")
    if point["status"]not in{"selected","unavailable_support","unavailable_calibration","unavailable_exact_coverage"}:raise ValueError("known matched-point result required")
    if point["status"]!="selected":
        if point["rule"]is not None or point["metrics"]is not None:raise ValueError("unavailable exact point cannot expose an accepting rule")
        return point
    _require_policy_state_support(record["support"])
    rule,metrics=point["rule"],point["metrics"]
    if (calibration["status"]!="fitted"or record["support"]["samples"]<requirements["min_samples"]or record["support"]["groups"]<requirements["min_groups"]
            or not isinstance(rule,dict)or set(rule)!={"min_confidence","min_margin","attack_threshold"}
            or any(type(v)not in(int,float)or not math.isfinite(v)or not 0<=v<=1.000001 for v in rule.values())
            or rule["min_confidence"]>1. or rule["min_margin"]>1. or rule["min_margin"]not in calibration_tools.MARGIN_GRID or not isinstance(metrics,dict)):
        raise ValueError("supported fixed-margin quantile POLICY point required")
    ints=("known_truth_windows","accepted","abstained","accepted_groups","accepted_errors","groups_with_any_accepted_error")
    if any(type(metrics.get(v))is not int or metrics[v]<0 for v in ints):raise ValueError("integer matched-point support required")
    errors=metrics["accepted_errors"];groups=metrics["accepted_groups"]
    if (metrics["known_truth_windows"]!=n or metrics["accepted"]!=k or metrics["abstained"]!=n-k
            or not requirements["min_accepted_groups"]<=groups<=min(k,record["support"]["groups"])or errors>k
            or errors/k>requirements["max_selective_risk"]+1e-12):raise ValueError("exact coverage or retained burden/group constraint violated")
    for key,expected in(("coverage_known_truth",k/n),("empirical_selective_risk",errors/k),("accepted_accuracy_known_truth",1-errors/k),
                       ("correct_fraction_all_known_truth",(k-errors)/n)):
        if type(metrics.get(key))not in(int,float)or not math.isclose(metrics[key],expected,abs_tol=1e-12,rel_tol=0):raise ValueError("matched-point denominator mismatch")
    binary=metrics["binary"];normal=record["support"]["samples_per_state"]["q0"];attacks=n-normal
    wrong_groups=metrics["groups_with_any_accepted_error"]
    group_fraction=metrics.get("empirical_accepted_group_any_error_fraction")
    if type(group_fraction)not in(int,float)or not math.isfinite(group_fraction)or wrong_groups>min(errors,groups)or not math.isclose(group_fraction,wrong_groups/groups,abs_tol=1e-12,rel_tol=0):
        raise ValueError("matched point group-error denominator mismatch")
    if (not normal or not attacks or any(type(binary.get(v))is not int or binary[v]<0 for v in("tp","fp","tn","fn"))
            or any(type(binary.get(v))not in(int,float)or not math.isfinite(binary[v])for v in("fpr","recall","threshold"))
            or binary["fp"]+binary["tn"]!=normal or binary["tp"]+binary["fn"]!=attacks
            or not math.isclose(binary["fpr"],binary["fp"]/normal,abs_tol=1e-12,rel_tol=0)
            or binary["fpr"]>requirements["max_fpr"]+1e-12 or binary["threshold"]!=rule["attack_threshold"]):
        raise ValueError("matched point violates complete-denominator false-alert constraint")
    return point


def final_logits(distributions):
    """Log FINAL probability mass with only the float64 underflow floor.

    Using 1e-12 would cap a legitimately small scored probability at NLL 27.6
    before temperature fitting. This keeps every representable positive mass;
    exact numerical zeros alone receive the explicit machine-range floor.
    """
    try:matrix=np.asarray([numeric_memory._distribution(row)for row in distributions])
    except (TypeError,ValueError):raise ValueError("finite normalized FINAL six-state scores required")from None
    if matrix.ndim!=2 or matrix.shape[1]!=6 or not len(matrix):
        raise ValueError("finite normalized FINAL six-state scores required")
    return np.log(np.maximum(matrix,np.finfo(float).tiny))


def _requirements():
    protocol = features.load_protocol()
    return ({k: copy.deepcopy(protocol["calibration_policy"][k]) for k in
        ("temperature_bounds", "min_samples", "min_groups", "min_groups_per_state")},
        {k: protocol["decision_policy"][k] for k in
        ("min_samples", "min_groups", "min_accepted_groups", "max_selective_risk", "min_coverage", "max_fpr")})


def classifier_names(name):
    if name == ACTION_ONLY:return ACTION_ONLY_NAMES
    if name not in CLASSIFIERS:raise ValueError("known r08b classifier required")
    return features.LEGACY_NAMES if name == "legacy" else features.feature_names(action=name == "corrected_action")


def fit_classifier(rows, labels, *, classifier):
    names = classifier_names(classifier);labels = list(labels)
    if len(rows) != len(labels) or len(rows) < 12 or any(type(q) is not int or not 0 <= q < 6 for q in labels) or set(labels) != set(range(6)):
        raise ValueError("all six states and sufficient independently admitted TRAIN required")
    matrix = np.asarray([[r["model_features"][n] for n in names] for r in rows], dtype=float)
    if not np.isfinite(matrix).all():raise ValueError("nonfinite classifier TRAIN")
    model = Pipeline([("standardscaler", StandardScaler()), ("logisticregression", LogisticRegression(
        C=1.0, class_weight="balanced", random_state=17, max_iter=2000))])
    model.fit(matrix, labels)
    if model[-1].n_iter_.max() >= model[-1].max_iter:raise ValueError("classifier did not converge within frozen iterations")
    return model


def action_only_features(rows,preprocessing):
    result=[]
    for original in rows:
        row=copy.deepcopy(original);vector={}
        for name in features.ACTION_NAMES:
            value=row["action_features"][name]
            vector[name]=float(value) if value is not None else preprocessing["imputation"][name]["median"]
            vector["available__"+name]=float(value is not None)
        vector["ledger_available"]=float(row["action_diagnostics"].get("ledger_available",False))
        row["model_features"]=vector;result.append(row)
    return result


def empty_action_diagnostic(reason="action_source_or_six_state_variation_unavailable"):
    return {"status":"unavailable_or_unselected","reason":reason,"classifier":None,"ood":None,
        "calibration":None,"policy":None,"train_support":{str(q):0 for q in range(6)}}


def classifier_sha256(model, names):
    return canonical_sha256({"protocol_sha256": PROTOCOL_SHA256, "feature_names": list(names),
        "C": model[-1].C, "max_iter": model[-1].max_iter, "class_weight": model[-1].class_weight,
        "random_state": model[-1].random_state, "classes": model[-1].classes_.tolist(),
        "coef": model[-1].coef_.tolist(), "intercept": model[-1].intercept_.tolist(),
        "scaler_mean": model[0].mean_.tolist(), "scaler_scale": model[0].scale_.tolist(), "scaler_var": model[0].var_.tolist()})


def fit_ood(rows, model, names):
    """Fixed TRAIN leave-campaign-out nearest neighbour heuristic, no labels."""
    matrix = model[0].transform(np.asarray([[r["model_features"][n] for n in names] for r in rows]))
    groups = [r["independent_group"] for r in rows]
    values = []
    for start in range(0, len(rows), 256):
        distances = cdist(matrix[start:start+256], matrix)
        for j, row in enumerate(distances):
            allowed = np.asarray([g != groups[start+j] for g in groups])
            if allowed.any():values.append(float(row[allowed].min()))
    return {"schema_version": 1, "kind": "train_leave_campaign_out_nearest_neighbour_r08b", "protocol_sha256": PROTOCOL_SHA256,
        "status": "available_heuristic" if len(values) == len(rows) and values else "unavailable_independent_train_campaigns",
        "threshold": float(np.quantile(values, .99)) if len(values) == len(rows) and values else None,
        "train_scaled_vectors": matrix.tolist(), "campaigns": groups,
        "leave_campaign_out_count": len(values), "quantile": .99, "certified_support": False}


def memory_policy():
    parent = numeric_memory.load_amendment()["memory_policy"]
    result = copy.deepcopy(parent)
    for k,v in features.load_protocol()["temporal_policy"].items():
        if k in result:result[k] = copy.deepcopy(v)
    return result


def fit_memory(streams, *, classifier_pin, reference_prior, provenance, software_fixture=False):
    """New B artifact; reuses only reviewed A numerical/statistical helpers.

    The orchestration caller supplies independently admitted TRAIN oracle and
    source provenance. This function never promotes an A artifact or claims
    that a numerical schema verifies an oracle outcome.
    """
    if not isinstance(provenance, dict) or not provenance:raise ValueError("admitted TRAIN source/target provenance required")
    if type(software_fixture) is not bool:raise ValueError("explicit software-fixture type required")
    for field in ("cohort_index_sha256", "source_inventory_sha256", "oracle_inventory_sha256"):
        numeric_memory._pin(provenance.get(field))
    reference = numeric_memory._distribution(reference_prior, positive=True)
    if not np.allclose(reference, np.full(6,1/6), atol=1e-12, rtol=0):raise ValueError("actual balanced weighted classifier reference required")
    # Simultaneous endpoints have no invented temporal order. Validate their
    # individual schemas, retain all known labels and locally exclude BOTH
    # adjoining ordered pairs. Other qualified trajectories remain usable.
    if not isinstance(streams,list) or not 1 <= len(streams) <= 4096:raise ValueError("bounded original TRAIN stream inventory required")
    checked = sorted([row for stream in streams for row in numeric_memory._streams([stream])],key=lambda r:r["stream_id"])
    if sum(len(s["samples"]) for s in checked) > 1000000:raise ValueError("TRAIN endpoint inventory exceeds numerical bound")
    if len({s["stream_id"] for s in checked}) != len(checked):raise ValueError("duplicate original TRAIN stream")
    anchors = [tuple(stream[k] for k in ("entity_id","scope_id","clock_id"))+(sample["original_receipt_s"],)
        for stream in checked for sample in stream["samples"]]
    anchor_counts=defaultdict(int)
    for anchor in anchors:anchor_counts[anchor]+=1
    ties = len(anchors)-len(set(anchors));policy = memory_policy();pair_streams=[]
    for stream in checked:
        fragments=[];segment=[]
        for sample in stream["samples"]:
            anchor=tuple(stream[k]for k in("entity_id","scope_id","clock_id"))+(sample["original_receipt_s"],)
            if anchor_counts[anchor]>1:
                if segment:fragments.append(segment);segment=[]
                fragments.append([sample])
            else:segment.append(sample)
        if segment:fragments.append(segment)
        for number,samples in enumerate(fragments):
            pair_streams.append({**stream,"stream_id":canonical_sha256([stream["stream_id"],number]),"samples":samples})
    left,right,deltas,support = numeric_memory._statistics(pair_streams, policy)
    counts = np.asarray(support["endpoint_counts"]);alpha = policy["dirichlet_alpha"]
    pi = (counts+alpha)/(counts.sum()+6*alpha)
    status, reason, profile = "refused_insufficient_train_support", "preregistered_endpoint_support_not_met", None
    if numeric_memory._support_met(support, policy):
        try:status,reason,profile = numeric_memory._optimize(left,right,deltas,pi,policy)
        except (ValueError, FloatingPointError, OverflowError):status,reason = "refused_optimization", "nonconverged_or_invalid_profile"
    half = profile["best_half_life_s"] if status == "fitted_label_memory_candidate" else None
    return {"schema_version": 1, "kind": "receipt_label_refresh_memory_r08b", "protocol_sha256": PROTOCOL_SHA256,
        "parent_numeric_protocol_sha256": numeric_memory.AMENDMENT_SHA256,
        "numeric_source_sha256": numeric_memory._implementation_pin(), "status": status, "reason": reason,
        "memory_policy": policy, "support": support, "pi": pi.tolist(), "lambda_per_s": math.log(2)/half if half is not None else None,
        "half_life_s": half, "fit_diagnostics": profile, "classifier_sha256": numeric_memory._pin(classifier_pin),
        "classifier_reference_prior": reference.tolist(), "training_inventory_sha256": canonical_sha256(checked),
        "dependence_inventory_sha256": canonical_sha256([{k:v for k,v in s.items() if k != "samples"} for s in checked]),
        "equal_receipt_anchor_count": ties,
        "tied_endpoint_count":sum(count for count in anchor_counts.values()if count>1),
        "original_stream_count":len(checked),"pair_stream_count":len(pair_streams),
        "tie_pair_policy":"local_break_both_sides_keep_all_known_endpoint_counts",
        "provenance": copy.deepcopy(provenance), "software_fixture": software_fixture,
        "interpretation": "conditional endpoint score-memory candidate, not physical attack rates or oracle admission"}


def _validate_memory(value, classifier_pin, fixture):
    if value is None:return
    fields = {"schema_version", "kind", "protocol_sha256", "parent_numeric_protocol_sha256", "numeric_source_sha256", "status", "reason",
        "memory_policy", "support", "pi", "lambda_per_s", "half_life_s", "fit_diagnostics", "classifier_sha256", "classifier_reference_prior",
        "training_inventory_sha256", "dependence_inventory_sha256", "equal_receipt_anchor_count", "tied_endpoint_count", "original_stream_count",
        "pair_stream_count", "tie_pair_policy", "provenance", "software_fixture", "interpretation"}
    if (not isinstance(value,dict) or set(value) != fields or value["schema_version"] != 1
            or value["kind"] != "receipt_label_refresh_memory_r08b" or value["protocol_sha256"] != PROTOCOL_SHA256
            or value["parent_numeric_protocol_sha256"] != numeric_memory.AMENDMENT_SHA256
            or value["numeric_source_sha256"] != numeric_memory._implementation_pin()
            or value["classifier_sha256"] != classifier_pin or value["software_fixture"] != fixture
            or value["memory_policy"] != memory_policy() or value["status"] not in numeric_memory._STATUSES
            or value["reason"] != numeric_memory._REASONS[value["status"]]):
        raise ValueError("new B memory model/provenance/source binding required")
    numeric_memory._distribution(value["pi"],positive=True)
    counts=value["support"].get("endpoint_counts")
    if (not isinstance(counts,list) or len(counts) != 6 or any(type(n) is not int or n < 0 for n in counts)
            or value["support"].get("known_endpoints") != sum(counts)):
        raise ValueError("actual endpoint counts required for TRAIN static prior")
    expected_pi=(np.asarray(counts)+.5)/(sum(counts)+3.)
    if not np.allclose(value["pi"],expected_pi,atol=1e-14,rtol=0):raise ValueError("TRAIN static prior differs from actual endpoint counts")
    if not np.allclose(numeric_memory._distribution(value["classifier_reference_prior"],positive=True),np.full(6,1/6),atol=1e-12,rtol=0):
        raise ValueError("invalid weighted reference prior")
    numeric_memory._validate_profile(value["fit_diagnostics"],value["memory_policy"],value["status"])
    if (any(type(value[n])is not int or value[n]<0 for n in("equal_receipt_anchor_count","tied_endpoint_count","original_stream_count","pair_stream_count"))
            or value["tie_pair_policy"]!="local_break_both_sides_keep_all_known_endpoint_counts"
            or value["original_stream_count"]<1 or value["pair_stream_count"]!=value["support"]["stream_count"]
            or value["pair_stream_count"]<value["original_stream_count"]
            or bool(value["equal_receipt_anchor_count"])!=bool(value["tied_endpoint_count"])
            or value["tied_endpoint_count"]>value["support"]["known_endpoints"]+value["support"]["skipped"]["unknown_endpoint"]):
        raise ValueError("memory duplicate-anchor accounting mismatch")
    fitted = value["status"] == "fitted_label_memory_candidate"
    support_met=numeric_memory._support_met(value["support"],value["memory_policy"])
    if (value["status"]=="refused_insufficient_train_support") == support_met:
        raise ValueError("memory support/refusal status disagrees with retained valid pair inventory")
    if fitted:
        half = numeric_memory._finite(value["half_life_s"],positive=True)
        if not math.isclose(value["lambda_per_s"],math.log(2)/half,rel_tol=1e-12):raise ValueError("memory rate/half-life mismatch")
        if not numeric_memory._support_met(value["support"],value["memory_policy"]):raise ValueError("memory support below frozen minima")
    elif value["lambda_per_s"] is not None or value["half_life_s"] is not None:raise ValueError("refused memory cannot supply a fitted rate")
    for field in ("cohort_index_sha256", "source_inventory_sha256", "oracle_inventory_sha256"):numeric_memory._pin(value["provenance"].get(field))
    features.canonical(value)


def score_source_sha256(bundle, variant):
    if variant == ACTION_ONLY:
        item=bundle["diagnostics"][ACTION_ONLY];model=item["classifier"]
        return canonical_sha256({"protocol_sha256":PROTOCOL_SHA256,"variant":ACTION_ONLY,
            "classifier_sha256":None if model is None else classifier_sha256(model,ACTION_ONLY_NAMES),
            "imputation":{n:bundle["preprocessing"]["imputation"][n]for n in features.ACTION_NAMES},"ood":item["ood"],
            "final_log_zero_floor":float(np.finfo(float).tiny)})
    classifier = _CLASSIFIER_FOR[variant]
    memory=bundle["supplemental"]["variants"][variant]["memory"]if variant==NO_ACTION_MEMORY else bundle["memory"]
    return canonical_sha256({"protocol_sha256": PROTOCOL_SHA256, "variant": variant,
        "controls_sha256":CONTROLS_SHA256 if variant==NO_ACTION_MEMORY else None,
        "classifier_sha256": classifier_sha256(bundle["classifiers"][classifier],classifier_names(classifier)),
        "preprocessing": bundle["preprocessing"], "ood": bundle["ood"][classifier],
        "final_log_zero_floor":float(np.finfo(float).tiny),
        "memory": memory if variant in VARIANTS[3:]+(NO_ACTION_MEMORY,) else None})


def validate_bundle(bundle, *, allow_software_fixture=False):
    required = {"schema_version", "kind", "protocol_sha256", "feature_schema_id", "preprocessing", "classifiers", "ood", "memory",
                "variants", "quality_support", "diagnostics", "supplemental", "provenance", "software_fixture"}
    if (not isinstance(bundle,dict) or set(bundle) != required or bundle["schema_version"] != 1
            or bundle["kind"] != KIND or bundle["protocol_sha256"] != PROTOCOL_SHA256
            or bundle["feature_schema_id"] != features.FEATURE_SCHEMA_ID or type(bundle["software_fixture"]) is not bool
            or bundle["software_fixture"] and not allow_software_fixture):raise ValueError("matching complete r08b bundle required; software fixture cannot be measured")
    fixture = bundle["software_fixture"]
    features.validate_preprocessing(bundle["preprocessing"],allow_software_fixture=allow_software_fixture)
    if bundle["preprocessing"]["software_fixture"] != fixture:raise ValueError("preprocessing fixture cannot be promoted")
    if set(bundle["classifiers"]) != set(CLASSIFIERS) or set(bundle["ood"]) != set(CLASSIFIERS):raise ValueError("all matched classifier paths required")
    for name, model in bundle["classifiers"].items():
        reference = Pipeline([("standardscaler",StandardScaler()),("logisticregression",LogisticRegression(C=1.,class_weight="balanced",random_state=17,max_iter=2000))])
        if (type(model) is not Pipeline or len(model.steps) != 2 or type(model[0]) is not StandardScaler
                or type(model[-1]) is not LogisticRegression or [n for n,_ in model.steps] != [n for n,_ in reference.steps]
                or any(model[i].get_params(deep=False) != reference[i].get_params(deep=False) for i in (0,-1))
                or list(model[-1].classes_) != list(range(6)) or model.n_features_in_ != len(classifier_names(name))
                or not np.isfinite(model[-1].coef_).all() or not np.isfinite(model[-1].intercept_).all()
                or model[-1].n_iter_.max() >= model[-1].max_iter):
            raise ValueError("preregistered converged six-state classifier required")
        ood = bundle["ood"][name]
        if ood.get("protocol_sha256") != PROTOCOL_SHA256 or ood.get("quantile") != .99 or ood.get("certified_support") is not False:
            raise ValueError("matching fixed TRAIN OOD heuristic required")
        matrix = np.asarray(ood["train_scaled_vectors"],dtype=float)
        if matrix.ndim != 2 or matrix.shape[1] != len(classifier_names(name)) or len(ood["campaigns"]) != len(matrix) or not np.isfinite(matrix).all():
            raise ValueError("complete finite TRAIN OOD reference required")
    _validate_memory(bundle["memory"],classifier_sha256(bundle["classifiers"]["corrected_action"],classifier_names("corrected_action")),fixture)
    if not isinstance(bundle["provenance"],dict) or not bundle["provenance"] or set(bundle["variants"]) != set(VARIANTS):raise ValueError("five paths and source provenance required")
    cal_req,policy_req = _requirements()
    for name,item in bundle["variants"].items():
        if set(item) != {"calibration","policy","status"}:raise ValueError("closed final calibration/policy path required")
        cal,policy = item["calibration"],item["policy"]
        if cal is not None:
            _temperature_artifact(cal,PROTOCOL_SHA256)
            if cal.get("score_source_sha256") != score_source_sha256(bundle,name) or not fixture and cal["requirements"] != cal_req:
                raise ValueError("calibration source path or support mismatch")
        if policy is not None:
            if cal is None:raise ValueError("policy requires linked calibration")
            _policy_artifact(policy,cal,PROTOCOL_SHA256)
            if policy["status"]=="selected":_require_policy_state_support(policy["support"])
            if not fixture and policy["requirements"] != policy_req:raise ValueError("policy differs from frozen constraints")
        status = "selected_research_candidate" if cal is not None and cal["status"] == "fitted" and policy is not None and policy["status"] == "selected" else "unavailable_or_unselected"
        if item["status"] != status:raise ValueError("variant availability contradicts calibration/policy")
    if not isinstance(bundle["diagnostics"],dict) or set(bundle["diagnostics"]) != {ACTION_ONLY}:raise ValueError("preregistered action-only diagnostic must remain accounted")
    diagnostic=bundle["diagnostics"][ACTION_ONLY]
    if set(diagnostic) != {"status","reason","classifier","ood","calibration","policy","train_support"}:
        raise ValueError("closed action-only fit/refusal artifact required")
    model=diagnostic["classifier"]
    if model is not None:
        reference=Pipeline([("standardscaler",StandardScaler()),("logisticregression",LogisticRegression(C=1.,class_weight="balanced",random_state=17,max_iter=2000))])
        if (type(model) is not Pipeline or len(model.steps) != 2 or type(model[0]) is not StandardScaler or type(model[-1]) is not LogisticRegression
                or any(model[i].get_params(deep=False) != reference[i].get_params(deep=False)for i in (0,-1))
                or list(model[-1].classes_) != list(range(6)) or model.n_features_in_ != len(ACTION_ONLY_NAMES)):
            raise ValueError("same preregistered action-only classifier required")
    elif diagnostic["calibration"] is not None or diagnostic["policy"] is not None or diagnostic["ood"] is not None:
        raise ValueError("unfitted action-only diagnostic cannot supply probability/policy")
    cal,policy=diagnostic["calibration"],diagnostic["policy"]
    if cal is not None:
        _temperature_artifact(cal,PROTOCOL_SHA256)
        if cal.get("score_source_sha256") != score_source_sha256(bundle,ACTION_ONLY) or not fixture and cal["requirements"] != cal_req:
            raise ValueError("action-only FINAL calibration source/support mismatch")
    if policy is not None:
        if cal is None:raise ValueError("action-only policy requires linked calibrator")
        _policy_artifact(policy,cal,PROTOCOL_SHA256)
        if policy["status"]=="selected":_require_policy_state_support(policy["support"])
        if not fixture and policy["requirements"] != policy_req:raise ValueError("action-only policy differs from frozen constraints")
    controls=load_controls();supplement=bundle["supplemental"]
    if (not isinstance(supplement,dict)or set(supplement)!={"protocol_sha256","parent_protocol_sha256","variants","operating_points"}
            or supplement["protocol_sha256"]!=CONTROLS_SHA256 or supplement["parent_protocol_sha256"]!=PROTOCOL_SHA256
            or set(supplement["variants"])!={NO_ACTION_MEMORY}):raise ValueError("strict additive controls companion required")
    item=supplement["variants"][NO_ACTION_MEMORY]
    if set(item)!={"memory","calibration","policy","status"}:raise ValueError("closed no-action memory companion required")
    _validate_memory(item["memory"],classifier_sha256(bundle["classifiers"]["corrected_no_action"],classifier_names("corrected_no_action")),fixture)
    cal,policy=item["calibration"],item["policy"]
    if cal is not None:
        _temperature_artifact(cal,PROTOCOL_SHA256)
        if cal.get("score_source_sha256")!=score_source_sha256(bundle,NO_ACTION_MEMORY)or not fixture and cal["requirements"]!=cal_req:
            raise ValueError("no-action memory requires own FINAL calibration and actual classifier binding")
    if policy is not None:
        if cal is None:raise ValueError("no-action memory policy requires linked calibrator")
        _policy_artifact(policy,cal,PROTOCOL_SHA256)
        if policy["status"]=="selected":_require_policy_state_support(policy["support"])
        if not fixture and policy["requirements"]!=policy_req:raise ValueError("no-action memory policy differs from parent requirements")
    expected="selected_research_candidate"if cal is not None and cal["status"]=="fitted"and policy is not None and policy["status"]=="selected"else"unavailable_or_unselected"
    if item["status"]!=expected:raise ValueError("supplement availability contradicts actual calibration/policy")
    points=supplement["operating_points"]
    if set(points)!=set(ALL_VARIANTS+(ACTION_ONLY,)):raise ValueError("all POLICY matched-point refusals must remain accounted")
    targets=controls["matched_operating_points"]["policy_coverage_targets"]
    for variant,policies in points.items():
        if set(policies)!={str(t)for t in targets}:raise ValueError("all frozen coverage targets required")
        cal=configuration(bundle,variant)["calibration"]
        for target,point in policies.items():
            if point is not None:
                if cal is None:raise ValueError("matched POLICY point requires its FINAL calibrator")
                validate_matched_point(point,cal,float(target))
    return bundle


def _temporal_rows(prepared, raw, artifact, variant):
    final = copy.deepcopy(raw);diagnostics = [None]*len(raw)
    if variant not in VARIANTS[3:]+(NO_ACTION_MEMORY,):return final,diagnostics
    elapsed=variant in(VARIANTS[4],NO_ACTION_MEMORY)
    if artifact is None or elapsed and artifact["status"] != "fitted_label_memory_candidate":
        return [None]*len(raw),[{"status":"memory_train_support_unavailable"} for _ in raw]
    previous = {};pi = np.asarray(artifact["pi"]);reference = artifact["classifier_reference_prior"]
    if variant == VARIANTS[3]:
        # This matched control has no recursive state or temporal ordering.
        return ([numeric_memory.fuse_scores(p,pi.tolist(),reference) if p is not None else None for p in raw],
            [{"status":"static_prior" if p is not None else "no_current_classifier_score",
              "public_session_key_only":True,"calibrated_feedback":False,"predicted_prior":pi.tolist()} for p in raw])
    anchor_counts = defaultdict(int)
    for row in prepared:
        anchor_counts[tuple(row[k] for k in ("public_entity_id","server_session_id","target_scope_id","reference_clock_id","run_start_epoch","model_asof_s"))] += 1
    for i,row in enumerate(prepared):
        key = (row["public_entity_id"],row["server_session_id"],row["target_scope_id"],row["reference_clock_id"],row["run_start_epoch"])
        if elapsed and anchor_counts[key+(row["model_asof_s"],)] > 1:
            final[i] = None;previous.pop(key,None);diagnostics[i] = {"status":"equal_or_backwards_receipt_refused"};continue
        old = previous.get(key);dt = None if old is None else row["model_asof_s"]-old["receipt"]
        if dt is not None and dt <= 0:
            final[i] = None;previous.pop(key,None);diagnostics[i] = {"status":"equal_or_backwards_receipt_refused"};continue
        reset = old is None or dt > artifact["memory_policy"]["max_pair_gap_s"]
        if raw[i] is None:
            previous.pop(key,None);final[i] = None;diagnostics[i] = {"status":"no_current_classifier_score"};continue
        prior = pi if variant == VARIANTS[3] or reset else np.asarray(old["distribution"])@numeric_memory.kernel(pi,artifact["lambda_per_s"],dt)
        final[i] = numeric_memory.fuse_scores(raw[i],prior.tolist(),reference,score_stage="raw_classifier")
        previous[key] = {"receipt":row["model_asof_s"],"distribution":final[i]}
        diagnostics[i] = {"status":"static_prior" if variant == VARIANTS[3] else "elapsed_memory", "elapsed_s":dt,
            "reset_to_train_pi":reset,"public_session_key_only":True,"calibrated_feedback":False,"predicted_prior":prior.tolist()}
    return final,diagnostics


def score_candidate(batch,bundle,*,variant=VARIANTS[0],action_admission=None,allow_software_fixture=False,apply_quality_support=True):
    if not isinstance(batch,AdmittedEnterpriseBatch):raise ValueError("protected input required")
    validate_bundle(bundle,allow_software_fixture=allow_software_fixture)
    if variant == ACTION_ONLY:return _score_action_only(batch,bundle,action_admission=action_admission,apply_quality_support=apply_quality_support)
    if variant not in ALL_VARIANTS:raise ValueError("unknown r08b variant")
    prepared = features.prepare_features(batch,action_admission=action_admission)
    name = _CLASSIFIER_FOR[variant]
    rows = features.transform(prepared,bundle["preprocessing"],action=name == "corrected_action",legacy=name == "legacy",allow_software_fixture=allow_software_fixture)
    names = classifier_names(name);model = bundle["classifiers"][name]
    available = [i for i,r in enumerate(rows) if r["model_features"] is not None and r["entity_resolved"]]
    raw = [None]*len(rows);distances = [None]*len(rows)
    if available:
        matrix = np.asarray([[rows[i]["model_features"][n] for n in names] for i in available])
        probabilities = model.predict_proba(matrix)
        scaled = model[0].transform(matrix);reference = np.asarray(bundle["ood"][name]["train_scaled_vectors"])
        if probabilities.shape != (len(available),6) or not np.isfinite(probabilities).all():raise ValueError("invalid classifier output")
        for i,p,d in zip(available,probabilities,_nearest_distances(scaled,reference)):
            raw[i] = p.tolist();distances[i] = float(d)
    memory=bundle["supplemental"]["variants"][variant]["memory"]if variant==NO_ACTION_MEMORY else bundle["memory"]
    final,temporal = _temporal_rows(rows,raw,memory,variant)
    derived = features.derived_batch(batch,prepared)
    gates = evidence_applicability(derived,final) if derived is not None else []
    result = []
    for i,row in enumerate(rows):
        reasons = list(row["model_reasons"])+gates[i]["reasons"]
        ood = bundle["ood"][name]
        if ood["status"] != "available_heuristic":reasons.append("ood_independent_train_support_unavailable")
        elif distances[i] is not None and distances[i] > ood["threshold"]:reasons.append("train_neighbour_distance_outside_prespecified_boundary")
        quality = bundle["quality_support"].get(variant,{}).get(row["quality_stratum"],{})
        if apply_quality_support and any(quality.get(p,0) < 5 for p in ("calibration_groups","policy_groups")):
            reasons.append("quality_stratum_calibration_or_policy_support_unavailable")
        if final[i] is None:reasons.append("final_score_unavailable")
        result.append({k:copy.deepcopy(row[k]) for k in ("sample_id","family_id","window_index","window_seconds","reference_clock_id","run_start_epoch",
            "public_entity_id","server_session_id","target_scope_id","entity_resolved","quality_tier","actor_multiplicity","model_asof_s","event_ids",
            "raw_first_receipt_s_by_event","proof_complete_first_receipt_s_by_event","source_window_keys","context","quality_stratum","coverage")})
        result[-1].update(raw_distribution=raw[i],final_uncalibrated_distribution=final[i],
            model_applicable=not reasons,applicability_reasons=sorted(set(reasons)),evidence=gates[i],
            baseline_support=None if row["baseline"] is None else {k:copy.deepcopy(row["baseline"][k]) for k in ("tier","support","eligible")},
            ood_distance=distances[i],ood_threshold=ood["threshold"],history_diagnostics=row["history_diagnostics"],
            temporal_diagnostics=temporal[i],action_diagnostics=row["action_diagnostics"],diagnostics=row["diagnostics"])
    return {"kind":KIND,"variant":variant,"protocol_sha256":PROTOCOL_SHA256,"ground_truth_used":False,
            "model_fitted":False,"software_fixture":bundle["software_fixture"],"results":result}


def _score_action_only(batch,bundle,*,action_admission,apply_quality_support):
    prepared=features.prepare_features(batch,action_admission=action_admission)
    rows=action_only_features(prepared,bundle["preprocessing"]);item=bundle["diagnostics"][ACTION_ONLY]
    model=item["classifier"];raw=[None]*len(rows);distance=[None]*len(rows)
    if model is not None:
        available=[i for i,r in enumerate(rows)if r["entity_resolved"]]
        if available:
            matrix=np.asarray([[rows[i]["model_features"][n]for n in ACTION_ONLY_NAMES]for i in available])
            p=model.predict_proba(matrix);d=_nearest_distances(model[0].transform(matrix),np.asarray(item["ood"]["train_scaled_vectors"]))
            for i,value,dist in zip(available,p,d):raw[i]=value.tolist();distance[i]=float(dist)
    derived=features.derived_batch(batch,prepared);gates=evidence_applicability(derived,raw)if derived is not None else []
    output=[]
    for i,row in enumerate(rows):
        quality=str((row["quality_tier"],"action_only",1 if len(row["event_ids"])==1 else 2 if len(row["event_ids"])==2 else 3))
        support=bundle["quality_support"].get(ACTION_ONLY,{}).get(quality,{})
        reasons=list(gates[i]["reasons"])
        if not row["entity_resolved"]:reasons.append("public_entity_unresolved")
        if row["context"]["service_class"] is None:reasons.append("service_class_not_enrolled")
        if model is None:reasons.append("action_only_train_source_or_variation_unavailable")
        elif item["ood"]["status"] != "available_heuristic":reasons.append("ood_independent_train_support_unavailable")
        elif distance[i] is not None and distance[i]>item["ood"]["threshold"]:reasons.append("train_neighbour_distance_outside_prespecified_boundary")
        if apply_quality_support and any(support.get(n,0)<5 for n in ("calibration_groups","policy_groups")):
            reasons.append("quality_stratum_calibration_or_policy_support_unavailable")
        output.append({k:copy.deepcopy(row[k])for k in ("sample_id","family_id","window_index","window_seconds","reference_clock_id","run_start_epoch",
            "public_entity_id","server_session_id","target_scope_id","entity_resolved","quality_tier","actor_multiplicity","model_asof_s","event_ids",
            "raw_first_receipt_s_by_event","proof_complete_first_receipt_s_by_event","source_window_keys","context","coverage")})
        output[-1].update(quality_stratum=quality,raw_distribution=raw[i],final_uncalibrated_distribution=raw[i],
            model_applicable=not reasons,applicability_reasons=sorted(set(reasons)),evidence=gates[i],baseline_support=None,
            ood_distance=distance[i],ood_threshold=None if item["ood"]is None else item["ood"]["threshold"],
            history_diagnostics={"status":"not_an_action_only_input"},temporal_diagnostics=None,action_diagnostics=row["action_diagnostics"],diagnostics=row["diagnostics"])
    return {"kind":KIND,"variant":ACTION_ONLY,"protocol_sha256":PROTOCOL_SHA256,"ground_truth_used":False,"model_fitted":False,
        "software_fixture":bundle["software_fixture"],"results":output}


def rules_only(batch):
    """Predeclared effect-vote diagnostic, no learned model or probabilities.

    Votes are explicit behavioural heuristics. Multiple phase votes abstain;
    absence of a vote cannot establish q0. Full source/authorization/outcome
    contracts are checked AFTER the independent heuristic nominates a phase.
    """
    from enterprise_context import NativeOutcomeHistory,assess_native_outcomes
    from enterprise_applicability import assess_applicability
    from authorization_evidence import assess_state_source_support
    from authz_context import assess_native_authorization
    prepared=features.prepare_entity_windows(batch);derived=features.derived_batch(batch,prepared)
    rows=[] if derived is None else derived.normalized_records();histories={};consumed={};output=[];observed_groups=set()
    for row,view in zip(rows,prepared):
        clock=(view["reference_clock_id"],view["run_start_epoch"])
        if clock not in histories:histories[clock]=NativeOutcomeHistory(batch.profile,batch.native);consumed[clock]=set()
        group=clock+(view["model_asof_s"],)
        if group not in observed_groups:
            for source,projection in zip(rows,prepared):
                if (projection["reference_clock_id"],projection["run_start_epoch"],projection["model_asof_s"])==group:
                    histories[clock].observe(source)
            observed_groups.add(group)
        events=row["events"];votes=[]
        http=[e for e in events if e["source"]in{"http","waf","api"}]
        if len({e.get("route")for e in http})>=3 and sum(int(e.get("status",0))==404 for e in http)>=len(http)/2:
            votes.append({"rule":"multiple_routes_mostly_404","state":1,"count":len(http)})
        flow=[e for e in events if e["source"]=="flow"]
        if len({e.get("target")for e in flow})>=3:votes.append({"rule":"multiple_flow_targets","state":1,"count":len(flow)})
        failures=sum(e["source"]=="auth"and e.get("result")in{"failure","denied","invalid"}for e in events)
        if failures>=3:votes.append({"rule":"three_observed_auth_failures","state":2,"count":failures})
        for operation,state in (("discovery_action",3),("remote_session_open",4),("collection_action",5)):
            count=sum(e.get("operation")==operation and e.get("result")=="success"for e in events)
            if count:votes.append({"rule":"observed_"+operation,"state":state,"count":count})
        states=sorted({v["state"]for v in votes});candidate=states[0]if len(states)==1 else None
        reasons=[];checks={}
        if candidate is None:reasons.append("no_unique_rule_phase_vote" if states else "no_rule_vote_does_not_establish_q0")
        else:
            checks={"deployment":assess_applicability(row,candidate,batch.profile,decision_time_s=view["model_asof_s"]),
                "native_outcome":assess_native_outcomes(row,candidate,batch.profile,batch.native,consumed[clock],history=histories[clock],decision_time_s=view["model_asof_s"]),
                "authorization":assess_native_authorization(row,candidate,batch.profile,batch.authorization.assessments_by_event),
                "state_source":assess_state_source_support(row,candidate,batch.profile)}
            reasons.extend(reason for check in checks.values()if check is not None and not check["applicable"]for reason in check["reasons"])
        if not view["entity_resolved"]:reasons.append("public_entity_unresolved")
        accepted=candidate is not None and not reasons
        output.append({k:copy.deepcopy(view[k])for k in ("sample_id","family_id","window_index","public_entity_id","server_session_id","target_scope_id","run_start_epoch","model_asof_s","event_ids",
            "raw_first_receipt_s_by_event","proof_complete_first_receipt_s_by_event")})
        output[-1].update(raw_distribution=None,calibrated_distribution=None,quality_stratum="rules_only_no_probability",rule_votes=votes,
            phase_candidates=states,evidence_checks=checks,probability_claimed=False,
            decision={"decision":"accepted"if accepted else"abstain","predicted_state":candidate if accepted else None,
                "candidate_state":candidate,"attack_detected":bool(accepted and candidate>0),"confidence":None,"margin":None,
                "attack_score":None,"reasons":sorted(set(reasons)),"interpretation":"fixed effect-vote phase heuristic, not a calibrated posterior"})
    return {"variant":"rules_only","protocol_sha256":PROTOCOL_SHA256,"ground_truth_used":False,"results":output}


def _saved_decision(probabilities,calibration,policy,source_reasons):
    reasons=list(source_reasons)
    if probabilities is None:reasons.append("saved_score_calibration_unavailable")
    if policy is None or policy["status"]!="selected":reasons.append("saved_POLICY_point_unavailable")
    if calibration is not None and policy is not None:
        if policy.get("kind")==MATCHED_KIND:
            validate_matched_point(policy,calibration,policy["coverage_target"])
            p=numeric_memory._distribution(probabilities)if probabilities is not None else None
            ordered=np.sort(p)if p is not None else None;rule=policy["rule"]
            confidence=float(ordered[-1])if ordered is not None else None
            margin=float(ordered[-1]-ordered[-2])if ordered is not None else None
            if rule is not None and p is not None:
                if confidence<rule["min_confidence"]:reasons.append("low_calibrated_confidence")
                if margin<rule["min_margin"]:reasons.append("low_calibrated_margin")
            accepted=not reasons
            score=float(p[1:].sum())if p is not None else None
            return {"decision":"accepted"if accepted else"abstain","predicted_state":int(np.argmax(p))if accepted else None,
                "candidate_state":int(np.argmax(p))if p is not None else None,"confidence":confidence,"margin":margin,
                "attack_detected":bool(accepted and score>=rule["attack_threshold"]),"attack_score":score,
                "attack_threshold":None if rule is None else rule["attack_threshold"],"reasons":sorted(set(reasons)),"diagnostic_only":True}
        return assess_prediction(probabilities,policy,applicable=not reasons,calibration_artifact=calibration,
            protocol_sha256=PROTOCOL_SHA256,applicability_reasons=sorted(set(reasons)))
    return {"decision":"abstain","predicted_state":None,"candidate_state":int(np.argmax(probabilities))if probabilities is not None else None,
        "attack_detected":False,"confidence":None,"margin":None,"attack_score":None,"reasons":sorted(set(reasons))}


def evaluate_batch(batch,bundle,*,variant=VARIANTS[0],action_admission=None,allow_software_fixture=False,sparse_sensitivity=False):
    scored = score_candidate(batch,bundle,variant=variant,action_admission=action_admission,allow_software_fixture=allow_software_fixture)
    settings = configuration(bundle,variant);cal,policy = settings["calibration"],settings["policy"]
    previous = {}
    for row in scored["results"]:
        final = row["final_uncalibrated_distribution"];reasons = list(row["applicability_reasons"])
        probabilities = apply_temperature(final_logits([final]),cal,protocol_sha256=PROTOCOL_SHA256)[0].tolist() if final is not None and cal is not None and cal["status"] == "fitted" else None
        if probabilities is None:reasons.append("final_temperature_not_fitted_or_scores_unavailable")
        if policy is None or policy["status"] != "selected":reasons.append("full_policy_not_selected")
        if sparse_sensitivity and len(row["event_ids"]) < 3:reasons.append("prespecified_n3_sensitivity_restriction")
        if policy is not None and cal is not None:
            decision = assess_prediction(probabilities,policy,applicable=not reasons,calibration_artifact=cal,
                protocol_sha256=PROTOCOL_SHA256,applicability_reasons=sorted(set(reasons)))
        else:decision = {"decision":"abstain","predicted_state":None,"candidate_state":int(np.argmax(final)) if final is not None else None,
            "confidence":None,"margin":None,"attack_score":None,"attack_threshold":None,"attack_detected":False,"reasons":sorted(set(reasons)),
            "calibration_status":"unavailable" if cal is None else cal["status"],"policy_status":"unavailable" if policy is None else policy["status"]}
        # Sum positive masses instead of subtracting a rounded p(q0)==1;
        # conditional phase scores remain defined for tiny nonzero mass.
        risk = None if probabilities is None else float(sum(probabilities[1:]))
        row.update(calibrated_distribution=probabilities,aggregate_attack_risk=risk,
            conditional_phase_scores=None if risk is None or risk <= 0 else [p/risk for p in probabilities[1:]],
            decision=decision,phase_uncertainty={"status":"unknown" if decision["predicted_state"] is None else "accepted_point_state",
                "source_applicable":row["model_applicable"],"physical_agent_identity_proved":False})
        score_only=_saved_decision(probabilities,cal,policy,[])
        row["model_only_policy_diagnostic"]={"candidate_state":score_only["predicted_state"],
            "passes_score_thresholds":score_only["predicted_state"]is not None,"thresholded_attack_candidate":score_only["attack_detected"],
            "source_evidence_gates_applied":False,"operational_claim":False}
        row["matched_operating_points"]={target:{"decision":_saved_decision(probabilities,cal,point,row["applicability_reasons"]),
            "POLICY_choice_selected":point is not None and point["status"]=="selected",
            "POLICY_target_coverage":float(target),"TEST_coverage_not_selected":True}
            for target,point in bundle["supplemental"]["operating_points"][variant].items()}
        parent_raw=(VARIANTS[1]if variant in(VARIANTS[1],NO_ACTION_MEMORY)else VARIANTS[2]if variant in VARIANTS[2:]else VARIANTS[0]if variant==VARIANTS[0]else None)
        row["shared_raw_policy_diagnostic"]=None
        if parent_raw is not None:
            parent=configuration(bundle,parent_raw);raw_cal,raw_policy=parent["calibration"],parent["policy"]
            shared=apply_temperature(final_logits([final]),raw_cal,protocol_sha256=PROTOCOL_SHA256)[0].tolist()if final is not None and raw_cal is not None and raw_cal["status"]=="fitted"else None
            row["shared_raw_policy_diagnostic"]={"parent_raw_variant":parent_raw,"transferred_temperature_calibration_is_individual_claim":False,
                "shared_calibrated_distribution":shared,"decision":_saved_decision(shared,raw_cal,raw_policy,row["applicability_reasons"])}
        key = (row["public_entity_id"],row["server_session_id"],row["target_scope_id"],row["reference_clock_id"],row["run_start_epoch"])
        old = previous.get(key);state = decision["predicted_state"]
        row["transition"] = {"status":"unavailable" if old is None or old["state"] is None or state is None else "changed_observed_labels" if old["state"] != state else "unchanged_observed_labels",
            "from_state":None if old is None else old["state"],"to_state":state,"whole_interval_observed":False,"physical_progression_proved":False}
        previous[key] = {"state":state,"receipt":row["model_asof_s"]}
    return scored
