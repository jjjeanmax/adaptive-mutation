"""Held-out final-score calibration and a session-constrained decision policy.

No TEST labels enter either fit. A source/effect support mask is supplied by
the protected integration layer and remains distinct from classifier scores.
This numerical module cannot authenticate an oracle, a benign-session review
or a support mask. It never turns missing evidence or no alarm into q0.
"""
from __future__ import annotations

from collections import defaultdict
import copy
import hashlib
from pathlib import Path
import sys

import numpy as np
from sklearn.metrics import f1_score

LAB=Path(__file__).resolve().parents[2]
if str(LAB) not in sys.path:sys.path.insert(0,str(LAB))
import probability_calibration as temperature
import entity_estimator_v4 as estimator
import train_normal_reference_v4 as reference

MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
KIND="entity_session_constrained_selective_policy_v4"
CONFIDENCE=(.6,.65,.7,.75,.8,.85,.9,.95)
MARGIN=(0.,.05,.1,.15,.2,.25,.3,.4,.5)
TARGETS=(.5,.7,.8,.9)


def need(value,reason):estimator.need(value,reason)
def sha(value):return reference.sha(value)


def _scores(values, model_sha256):
    values=list(values)
    need(values and len(values)<=200000,"bounded_nonempty_FINAL_score_inventory_required")
    matrix=[];seen=set()
    for row in values:
        need(type(row)is dict and row.get("kind")==estimator.KIND and
             row.get("model_sha256")==model_sha256 and row["feature_id"] not in seen,
             "one_pinned_model_unique_feature_score_inventory_required")
        p=row["final_uncalibrated_distribution"]
        if p is None:
            need(row["applicable"] is False and row["reasons"],"unscored_row_must_explicitly_abstain")
            matrix.append([1/6]*6);seen.add(row["feature_id"]);continue
        need(type(p)is list and len(p)==6 and all(type(v)in(int,float)and np.isfinite(v)and 0<=v<=1 for v in p)
             and abs(sum(p)-1)<1e-8,"normalized_FINAL_six_state_scores_required")
        need(type(row["applicable"])is bool and type(row["reasons"])is list,
             "explicit_source_and_model_applicability_required")
        matrix.append(p);seen.add(row["feature_id"])
    return values,np.asarray(matrix)


def inventory_sha256(scores,labels,groups):
    return sha({"scores":list(scores),"labels":list(labels),"actual_component_ids":list(groups)})


def _paired(scores,labels,groups,model_sha256,expected_inventory_sha256):
    rows,matrix=_scores(scores,model_sha256)
    labels,groups=list(labels),list(groups)
    need(len(rows)==len(labels)==len(groups)and all(y is None or type(y)is int and 0<=y<6 for y in labels)
         and all(type(g)is str and 0<len(g)<=256 for g in groups),"paired_independently_reviewed_labels_and_components_required")
    need(inventory_sha256(rows,labels,groups)==expected_inventory_sha256,
         "externally_reserved_partition_inventory_required")
    return rows,matrix,labels,groups


def _stratum(row):
    q=row["quality"]
    sparse="n1"if q["sparse_n1"]else"n2"if q["sparse_n2"]else"n3plus"
    profile=row["normal_reference_profile"]
    return sha([row["identity"]["source_family"],sparse,None if profile is None else profile["tier"]])


def _partition_tokens(rows,groups):
    return {"features":sorted(r["feature_id"]for r in rows),
        "sessions":sorted({r["session_key"]for r in rows}),
        "observations":sorted({v for r in rows for v in r["original_observation_tokens"]}),
        "components":sorted({sha(g)for g in groups})}


def _disjoint(left,right):
    need(set(left)==set(right)=={"features","sessions","observations","components"},"closed_partition_token_inventory_required")
    for name in left:
        need(not set(left[name])&set(right[name]),"observed_partition_overlap_"+name)


def _state_strata(rows,labels,groups):
    values=defaultdict(lambda:defaultdict(set))
    for row,y,g in zip(rows,labels,groups):
        if y is not None and row["final_uncalibrated_distribution"] is not None:values[_stratum(row)][str(y)].add(g)
    return {k:{str(y):len(v.get(str(y),set()))for y in range(6)}for k,v in values.items()}


def calibrate(scores,labels,groups,*,partition,model_sha256,protocol_sha256,
              expected_inventory_sha256,TRAIN_partition_tokens=None,software_fixture=False):
    need(partition=="calibration","temperature_fit_requires_CALIBRATION_only")
    need(type(software_fixture)is bool,"explicit_software_fixture_boolean_required")
    estimator.method_profile()
    need(software_fixture or protocol_sha256==estimator.METHOD_SHA,"actual_V4_method_profile_binding_required")
    rows,matrix,labels,groups=_paired(scores,labels,groups,model_sha256,expected_inventory_sha256)
    current_tokens=_partition_tokens(rows,groups)
    if TRAIN_partition_tokens is None:
        need(software_fixture,"actual_MODEL_TRAIN_partition_inventory_required")
        TRAIN_partition_tokens={k:[]for k in current_tokens}
    need(all(r["TRAIN_partition_tokens_sha256"]==sha(TRAIN_partition_tokens)for r in rows),"MODEL_TRAIN_partition_inventory_pin_mismatch")
    _disjoint(current_tokens,TRAIN_partition_tokens)
    known=[i for i,y in enumerate(labels)if y is not None and rows[i]["final_uncalibrated_distribution"] is not None]
    need(known,"known_CALIBRATION_labels_required")
    requirements=None
    if software_fixture:requirements={"min_samples":6,"min_groups":2,"min_groups_per_state":1,"temperature_bounds":[.05,20.]}
    fitted=temperature.fit_temperature(np.log(np.maximum(matrix[known],np.finfo(float).tiny)),
        [labels[i]for i in known],group_ids=[groups[i]for i in known],
        protocol_sha256=protocol_sha256,requirements=requirements)
    strata=defaultdict(set)
    for i in known:strata[_stratum(rows[i])].add(groups[i])
    return {"schema_version":4,"kind":"held_out_FINAL_entity_temperature_v4",
        "model_sha256":model_sha256,"protocol_sha256":protocol_sha256,
        "partition":"calibration","inventory_sha256":expected_inventory_sha256,
        "software_fixture":software_fixture,"temperature":fitted,
        "quality_stratum_groups":{k:len(v)for k,v in strata.items()},
        "quality_stratum_state_groups":_state_strata(rows,labels,groups),
        "partition_tokens":current_tokens,"TRAIN_partition_tokens":TRAIN_partition_tokens,
        "unknown_rows_retained":len(rows)-len(known),"final_score_stage":True,
        "known_but_unscored_rows":sum(y is not None and r["final_uncalibrated_distribution"] is None for r,y in zip(rows,labels)),
        "source_mask_or_oracle_attested":False,"TEST_labels_used":False}


def probabilities(scores,calibration,*,allow_software_fixture=False):
    need(calibration["kind"]=="held_out_FINAL_entity_temperature_v4"and calibration["partition"]=="calibration",
         "FINAL_CALIBRATION_artifact_required")
    need(not calibration["software_fixture"]or allow_software_fixture is True,"software_calibration_cannot_be_measured")
    rows,matrix=_scores(scores,calibration["model_sha256"])
    calibrated=temperature.apply_temperature(np.log(np.maximum(matrix,np.finfo(float).tiny)),
        calibration["temperature"],protocol_sha256=calibration["protocol_sha256"])
    return rows,np.asarray(calibrated)


def _accept(matrix,eligible,confidence,margin):
    sorted_p=np.sort(matrix,axis=1)
    return np.asarray(eligible,dtype=bool)&(sorted_p[:,-1]>=confidence)&(sorted_p[:,-1]-sorted_p[:,-2]>=margin)


def _metrics(rows,matrix,labels,groups,accepted,normal_sessions):
    known=np.asarray([y is not None for y in labels]);ys=np.asarray([-1 if y is None else y for y in labels])
    predicted=matrix.argmax(axis=1)
    # c>=.6 and a=.5 make this exactly accepted AND active, including ties.
    alarm=accepted&(1-matrix[:,0]>=.5)
    need(np.array_equal(alarm,accepted&(predicted>0)),"active_state_alarm_equivalence_broken")
    accepted_known=accepted&known
    normal=set(normal_sessions)
    alarmed={row["session_key"]for row,a in zip(rows,alarm)if a and row["session_key"]in normal}
    known_n=int(known.sum());accepted_n=int(accepted_known.sum())
    errors=int((accepted_known&(predicted!=ys)).sum())
    active_truth=ys>0
    normal_truth=ys==0
    predicted_with_reject=np.where(accepted,predicted,-1)
    return {"known_windows":known_n,"accepted_known_windows":accepted_n,
        "coverage":accepted_n/known_n if known_n else None,
        "selective_risk":errors/accepted_n if accepted_n else None,
        "accepted_errors":errors,"unknown_rows":int((~known).sum()),
        "accepted_groups":len({g for g,a,k in zip(groups,accepted,known)if a and k}),
        "macro_f1_abstention_is_miss":float(f1_score(ys[known],predicted_with_reject[known],labels=list(range(6)),average="macro",zero_division=0))if known_n else None,
        "confirmed_benign_sessions":len(normal),"benign_sessions_with_alarm":len(alarmed),
        "session_false_alarm_fraction":len(alarmed)/len(normal)if normal else None,
        "known_q0_windows":int(normal_truth.sum()),"false_active_known_q0_windows":int((alarm&normal_truth).sum()),
        "window_false_alarm_fraction":float((alarm&normal_truth).sum()/normal_truth.sum())if normal_truth.any()else None,
        "binary_recall_all_known_active":float((alarm&active_truth).sum()/active_truth.sum())if active_truth.any()else None}


def select(scores,labels,groups,*,partition,calibration,expected_inventory_sha256,
           confirmed_benign_session_keys,effect_support_mask,
           diagnostic_coverage_target=None,software_fixture=False):
    need(partition=="policy","decision_selection_requires_POLICY_only")
    rows,_,labels,groups=_paired(scores,labels,groups,calibration["model_sha256"],expected_inventory_sha256)
    current_tokens=_partition_tokens(rows,groups)
    _disjoint(current_tokens,calibration["TRAIN_partition_tokens"])
    _disjoint(current_tokens,calibration["partition_tokens"])
    need(type(software_fixture)is bool and software_fixture==calibration["software_fixture"],"same_explicit_fixture_domain_required")
    rows,matrix=probabilities(rows,calibration,allow_software_fixture=software_fixture)
    normal=list(confirmed_benign_session_keys)
    need(normal and len(normal)==len(set(normal))and all(type(k)is str and k for k in normal),
         "externally_reviewed_unique_benign_session_inventory_required")
    need(all(y in(None,0)for row,y in zip(rows,labels)if row["session_key"]in normal),
         "confirmed_benign_session_contains_active_truth")
    need(all(row["session_key"]in normal for row,y in zip(rows,labels)if y==0),
         "known_q0_session_missing_from_complete_benign_roster")
    effects=list(effect_support_mask)
    need(len(effects)==len(rows)and all(type(v)is bool for v in effects),"protected_effect_support_mask_required")
    if diagnostic_coverage_target is not None:need(diagnostic_coverage_target in TARGETS,"reserved_diagnostic_coverage_target_required")
    known=[i for i,y in enumerate(labels)if y is not None]
    observed=estimator.support([rows[i]for i in known],[labels[i]for i in known],[groups[i]for i in known])
    requirements={"min_samples":120,"min_groups":30,"min_groups_per_state":5,"min_accepted_groups":30,
        "max_selective_risk":.1,"min_coverage":.7 if diagnostic_coverage_target is None else diagnostic_coverage_target,
        "max_window_fpr":.05,"max_session_fpr":.05,"quality_stratum_min_groups":5}
    if software_fixture:requirements.update(min_samples=6,min_groups=2,min_groups_per_state=1,min_accepted_groups=2,quality_stratum_min_groups=1)
    result={"schema_version":4,"kind":KIND,"module_sha256":MODULE_SHA,"partition":"policy",
        "model_sha256":calibration["model_sha256"],"calibration_sha256":sha(calibration),
        "protocol_sha256":calibration["protocol_sha256"],"inventory_sha256":expected_inventory_sha256,
        "software_fixture":software_fixture,"support":observed,"requirements":requirements,
        "confirmed_benign_session_inventory_sha256":sha(sorted(normal)),"confirmed_benign_sessions":len(normal),
        "quality_stratum_groups":{},"quality_stratum_state_groups":{},"partition_tokens":current_tokens,
        "status":"unavailable_support","reason":None,"rule":None,"metrics":None,
        "diagnostic_only":diagnostic_coverage_target is not None,"deployment_selected":False,
        "source_effects_benign_session_or_oracle_attested":False,"TEST_labels_used":False}
    if observed["samples"]<requirements["min_samples"]or observed["groups"]<requirements["min_groups"]or min(observed["groups_per_state"].values())<requirements["min_groups_per_state"]:
        result["reason"]="POLICY_actual_state_component_support_unavailable";return result
    strata=defaultdict(set)
    for i in known:strata[_stratum(rows[i])].add(groups[i])
    result["quality_stratum_groups"]={k:len(v)for k,v in strata.items()}
    result["quality_stratum_state_groups"]=_state_strata(rows,labels,groups)
    eligible=[r["applicable"]and effects[i]and min(calibration["quality_stratum_groups"].get(_stratum(r),0),
        len(strata[_stratum(r)]),calibration["quality_stratum_state_groups"].get(_stratum(r),{}).get(str(int(matrix[i].argmax())),0),
        result["quality_stratum_state_groups"].get(_stratum(r),{}).get(str(int(matrix[i].argmax())),0))>=requirements["quality_stratum_min_groups"]for i,r in enumerate(rows)]
    choices=[]
    if diagnostic_coverage_target is None:
        confidences=CONFIDENCE;target_count=None
    else:
        target_count=int(np.ceil(diagnostic_coverage_target*len(known)))
        confidences=sorted({float(max(p))for p,ok in zip(matrix,eligible)if ok and max(p)>=.6})
    for confidence in confidences:
        for margin in MARGIN:
            accepted=_accept(matrix,eligible,confidence,margin)
            metrics=_metrics(rows,matrix,labels,groups,accepted,normal)
            if target_count is not None and metrics["accepted_known_windows"]!=target_count:continue
            if (metrics["coverage"]>=requirements["min_coverage"]and metrics["accepted_groups"]>=requirements["min_accepted_groups"]and
                metrics["selective_risk"]is not None and metrics["selective_risk"]<=requirements["max_selective_risk"]and
                metrics["window_false_alarm_fraction"]is not None and metrics["window_false_alarm_fraction"]<=requirements["max_window_fpr"]and
                metrics["session_false_alarm_fraction"]<=requirements["max_session_fpr"]):
                choices.append((metrics["coverage"],-metrics["selective_risk"],-confidence,-margin,metrics))
    if not choices:
        result.update(status="unavailable_constraints",reason="no_rule_satisfies_window_and_session_risk_constraints"if target_count is None else
            "exact_matched_coverage_unavailable_under_same_risk_constraints");return result
    best=max(choices,key=lambda item:item[:4])
    result.update(status="selected",reason="POLICY_only_predeclared_grid_constraints_satisfied",
        rule={"min_confidence":-best[2],"min_margin":-best[3],"attack_threshold":.5},metrics=best[4])
    return result


def decide(scores,*,calibration,policy,effect_support_mask,allow_software_fixture=False):
    """No labels or campaigns accepted; every abstention keeps its reasons."""
    need(policy["kind"]==KIND and policy["calibration_sha256"]==sha(calibration)and
         policy["model_sha256"]==calibration["model_sha256"],"linked_MODEL_CALIBRATION_POLICY_required")
    need(not policy["software_fixture"]or allow_software_fixture is True,"software_policy_cannot_be_measured")
    rows,matrix=probabilities(scores,calibration,allow_software_fixture=allow_software_fixture)
    effects=list(effect_support_mask)
    need(len(effects)==len(rows)and all(type(v)is bool for v in effects),"protected_effect_support_mask_required")
    result=[]
    for i,row in enumerate(rows):
        p=matrix[i];candidate=int(p.argmax());rank=np.sort(p);reasons=list(row["reasons"])
        score_available=row["final_uncalibrated_distribution"] is not None
        if not effects[i]:reasons.append("candidate_effect_evidence_support_unavailable")
        if min(calibration["quality_stratum_groups"].get(_stratum(row),0),policy["quality_stratum_groups"].get(_stratum(row),0))<policy["requirements"]["quality_stratum_min_groups"]:
            reasons.append("CALIBRATION_or_POLICY_quality_stratum_support_unavailable")
        if min(calibration["quality_stratum_state_groups"].get(_stratum(row),{}).get(str(candidate),0),
               policy["quality_stratum_state_groups"].get(_stratum(row),{}).get(str(candidate),0))<policy["requirements"]["quality_stratum_min_groups"]:
            reasons.append("CALIBRATION_or_POLICY_state_quality_stratum_support_unavailable")
        if policy["status"]!="selected":reasons.append("POLICY_rule_unavailable")
        else:
            if rank[-1]<policy["rule"]["min_confidence"]:reasons.append("confidence_below_POLICY_threshold")
            if rank[-1]-rank[-2]<policy["rule"]["min_margin"]:reasons.append("margin_below_POLICY_threshold")
        accepted=not reasons and row["applicable"]
        result.append({"feature_id":row["feature_id"],"entity_key":row["entity_key"],
            "identity":copy.deepcopy(row["identity"]),"distribution":p.tolist()if score_available else None,"candidate_state":candidate if score_available else None,
            "session_key":row["session_key"],
            "state":candidate if accepted else None,"accepted":accepted,
            "alarm":bool(accepted and candidate>0),"confidence":float(rank[-1])if score_available else None,"margin":float(rank[-1]-rank[-2])if score_available else None,
            "reasons":sorted(set(reasons)),"model_sha256":policy["model_sha256"],
            "calibration_sha256":sha(calibration),"policy_sha256":sha(policy),
            "physical_actor_attribution":"unresolved","automatic_defender_action_authorized":False})
    return result
