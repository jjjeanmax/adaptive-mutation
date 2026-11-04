"""Inference-only r07 evaluator runtime for EVE-NG/Zeek/Suricata observations.

Input JSONL records: {family_id, window_index, events:[normalized observations]}.
Ground truth, scenario identifiers and labels are forbidden at runtime.
"""
from __future__ import annotations
import argparse, copy, hashlib, json, math
from pathlib import Path
from itertools import groupby
import joblib
import numpy as np
from telemetry_adapter import normalize_events
from r07_features import (vectorize_records, P1, P2, P3, CORPORATE_FEATURE_SCHEMA_ID,
    CORPORATE_FEATURE_SETS)
from r07_models import X, causal_filter
from uncertainty import window_decision, observed_source_mask
from enterprise_applicability import assess_applicability, attach_transitions
from q2_support import (Q2IAMSnapshot, Q2Calibration, validate_q2_support_profile,
    admit_q2_iam_windows, load_q2_iam_snapshot, load_q2_calibration)
from enterprise_context import NativeEvidenceSnapshot, NativeOutcomeHistory, load_native_evidence, assess_native_outcomes, validate_native_windows, admit_native_windows
from authorization_evidence import admit_authorization_windows, assess_state_source_support
from authz_context import assess_native_authorization

FORBIDDEN={"scenario","state_label","attack_binary","behavior_label","behavior_labels",
           "attack_id","attack_ids","attack_mapping_status","ground_truth","q_true","truth"}
FEATURE_SETS={"P1":P1,"P2":P2,"P3":P3}
FEATURE_SCHEMAS={"r07":FEATURE_SETS,CORPORATE_FEATURE_SCHEMA_ID:CORPORATE_FEATURE_SETS}
BEHAVIOR_UNAVAILABLE="unavailable_unlabeled_corporate_cohort"


def _behavior_status(bundle):
    classifier=bundle.get("technique_classifier")
    unavailable=bundle.get("behavior_claims")==BEHAVIOR_UNAVAILABLE
    if (classifier is None)!=unavailable:
        raise ValueError("state-only behavior output requires explicit unavailable claims and no technique classifier")
    return BEHAVIOR_UNAVAILABLE if unavailable else "classifier_outputs"


def _feature_schema(bundle):
    identifier=bundle.get("feature_schema_id","r07")
    if not isinstance(identifier,str) or identifier not in FEATURE_SCHEMAS:
        raise ValueError("unknown runtime feature schema")
    return identifier,FEATURE_SCHEMAS[identifier]

def load_bundle(path):
    # Hash the actual artifact being loaded, not a user-provided model identifier.
    digest=hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda:handle.read(1024*1024),b""):digest.update(chunk)
        handle.seek(0)
        bundle=joblib.load(handle)
    required={"state_models","anomaly_model","technique_classifier","transition_matrix",
              "initial_state_prior","attack_thresholds","uncertainty_thresholds","feature_sets"}
    missing=required-set(bundle)
    if missing: raise ValueError(f"model bundle missing keys: {sorted(missing)}")
    _behavior_status(bundle)
    _,schemas=_feature_schema(bundle)
    if tuple(bundle["feature_sets"]["P3"])!=tuple(schemas["P3"]):
        raise ValueError("runtime feature schema does not match trained P3 schema")
    bundle["_runtime_model_sha256"]=digest.hexdigest()
    return bundle

def _timing(record,events,evaluation_time_s,evaluation_clock_domain):
    clock=record.get("clock_domain")
    if evaluation_time_s is not None and (clock is None or clock!=evaluation_clock_domain):
        raise ValueError("evaluation time requires the same explicit clock domain as every window")
    latest_observed=max((e["occurred_s"] for e in events),default=None)
    latest_received=max((e["received_s"] for e in events),default=None)
    if evaluation_time_s is not None and latest_received is not None and evaluation_time_s<latest_received:
        raise ValueError("evaluation time cannot precede an observed receipt")
    return {"clock_domain":clock,"window_start_s":record.get("window_start_s"),
            "window_end_s":record.get("window_end_s"),"window_seconds":record.get("window_seconds"),
            "latest_observed_s":latest_observed,"latest_received_s":latest_received,
            "max_reported_delivery_lag_s":max((e["received_s"]-e["occurred_s"] for e in events),default=None),
            "delivery_lag_basis":"supplied event timestamps; replay does not measure live collection latency",
            "evaluation_time_s":evaluation_time_s,
            "observation_age_s":evaluation_time_s-latest_observed
                if evaluation_time_s is not None and latest_observed is not None else None}

def evaluate_windows(records,bundle,*,enterprise_profile=None,evaluation_time_s=None,evaluation_clock_domain=None,native_evidence=None,variant="P3",q2_evidence=None,q2_calibration=None,authorization_evidence=None):
    if not records: raise ValueError("no windows supplied")
    # Keep loader-bound inputs immutable when comparing several model variants.
    # The existing normalization path adds derived fields to its working rows.
    if authorization_evidence is not None or (isinstance(enterprise_profile,dict) and "native_authorization_contract" in enterprise_profile):
        records=copy.deepcopy(records)
    authorization_admission=admit_authorization_windows(records,enterprise_profile,authorization_evidence)
    behavior_status=_behavior_status(bundle)
    feature_schema_id,feature_sets=_feature_schema(bundle)
    if feature_schema_id==CORPORATE_FEATURE_SCHEMA_ID and (
            enterprise_profile is None or not isinstance(enterprise_profile.get("native_outcome_evidence"),dict)):
        raise ValueError("corporate feature schema requires an explicit native evidence deployment profile")
    policy=validate_q2_support_profile(enterprise_profile) if enterprise_profile is not None else None
    if q2_evidence is not None or q2_calibration is not None:
        if policy is None or policy["schema_version"]!=2:
            raise ValueError("q2 artifacts require the explicit schema2 deployment profile")
        if q2_evidence is not None and not isinstance(q2_evidence,Q2IAMSnapshot):
            raise ValueError("q2 evidence requires the enrolled raw batch snapshot loader")
        if q2_calibration is not None and not isinstance(q2_calibration,Q2Calibration):
            raise ValueError("q2 calibration requires the independently pinned artifact loader")
    if variant not in FEATURE_SETS:
        raise ValueError("runtime variant must be P1, P2 or P3")
    features_schema=feature_sets[variant]
    if tuple(bundle.get("feature_sets",{}).get(variant,()))!=tuple(features_schema):
        raise ValueError("runtime feature schema does not match trained "+variant+" schema")
    if variant not in bundle.get("state_models",{}):
        raise ValueError("selected runtime state model is missing: "+variant)
    if native_evidence is not None and (enterprise_profile is None or "native_outcome_evidence" not in enterprise_profile):
        raise ValueError("native evidence requires the matching corporate deployment profile")
    if native_evidence is not None and not isinstance(native_evidence,NativeEvidenceSnapshot):
        raise ValueError("native evidence must come from the enrolled collector snapshot loader")
    validate_native_windows(records)
    native_admission=admit_native_windows(records,enterprise_profile if enterprise_profile is not None else {},native_evidence)
    q2_admission=admit_q2_iam_windows(records,enterprise_profile if enterprise_profile is not None else {},q2_evidence)
    if evaluation_time_s is not None:
        if (isinstance(evaluation_time_s,bool) or not isinstance(evaluation_time_s,(int,float))
                or not math.isfinite(evaluation_time_s) or evaluation_time_s<0):
            raise ValueError("evaluation_time_s must be finite and nonnegative")
        if evaluation_clock_domain!="run_relative":
            raise ValueError("evaluation time requires explicit run_relative clock domain")
    for i,r in enumerate(records):
        if FORBIDDEN.intersection(r):
            raise ValueError(f"ground-truth field present in runtime input window {i}")
        if "family_id" not in r or "window_index" not in r or "events" not in r:
            raise ValueError(f"window {i} must contain family_id, window_index and events")
        norm=normalize_events(r["events"])
        r["events"]=norm["events"]
        r["available_sources"]=norm["available_sources"]
        r["normalization_counts"]=norm["counts"]
    rows=vectorize_records(records)
    anomaly=bundle["anomaly_model"]
    for row,features in rows:
        features["anomaly_score"]=float(anomaly.score_one(features)["anomaly_score"])
    x=X(rows,features_schema)
    state_model=bundle["state_models"][variant]
    probabilities=state_model.predict_proba(x)
    if variant=="P3":
        probabilities=causal_filter(rows,probabilities,bundle["transition_matrix"],
                                    bundle["initial_state_prior"])
    classifier=bundle["technique_classifier"]
    technique_classifier=[]
    for row,features in rows:
        technique_classifier.append(classifier.predict_one(features) if classifier is not None else [])
    threshold=float(bundle["attack_thresholds"][variant])
    uncertainty_cfg=bundle["uncertainty_thresholds"][variant]
    results=[];consumed_native_anchors=set();native_outcomes_by_row={}
    if enterprise_profile is not None:
        native_history=NativeOutcomeHistory(enterprise_profile,native_evidence)
        # Only this evidence gate follows receipt order. Feature histories,
        # model probabilities, P3 filtering and output keep their original order.
        received_order=sorted(zip(rows,probabilities),key=lambda item:NativeOutcomeHistory.received_cutoff(item[0][0]))
        for _,received_group in groupby(received_order,key=lambda item:NativeOutcomeHistory.received_cutoff(item[0][0])):
            group=list(received_group)
            # Equal receipt watermarks represent facts already available at the
            # same decision time; native joins still bind independent entities.
            for (row,_),_ in group:
                native_history.observe(row)
            for (row,_),proba in group:
                native_outcomes_by_row[id(row)]=assess_native_outcomes(row,int(np.argmax(proba)),enterprise_profile,
                    native_evidence,consumed_native_anchors,history=native_history,decision_time_s=evaluation_time_s)
    for i,((row,features),proba,techniques) in enumerate(zip(rows,probabilities,technique_classifier)):
        present={e.get("source") for e in row["events"]}
        decision=window_decision(proba,observed_source_mask(row),threshold,uncertainty_cfg)
        base_attack_detected=decision["attack_detected"]
        applicability=None
        native_outcomes=None
        authorization_outcomes=None
        state_source_support=None
        if enterprise_profile is not None:
            applicability=assess_applicability(row,int(np.argmax(proba)),enterprise_profile,
                q2_evidence=q2_evidence,q2_calibration=q2_calibration,decision_time_s=evaluation_time_s)
            native_outcomes=native_outcomes_by_row[id(row)]
            if not native_outcomes["applicable"]:
                applicability={**applicability,"applicable":False,
                    "reasons":applicability["reasons"]+native_outcomes["reasons"]}
            authorization_outcomes=assess_native_authorization(row,int(np.argmax(proba)),enterprise_profile,
                authorization_evidence.assessments_by_event if authorization_evidence is not None else None)
            if authorization_outcomes is not None and not authorization_outcomes["applicable"]:
                applicability={**applicability,"applicable":False,
                    "reasons":applicability["reasons"]+authorization_outcomes["reasons"]}
            state_source_support=assess_state_source_support(row,int(np.argmax(proba)),enterprise_profile)
            if state_source_support is not None and not state_source_support["applicable"]:
                applicability={**applicability,"applicable":False,
                    "reasons":applicability["reasons"]+state_source_support["reasons"]}
            if not applicability["applicable"]:
                decision={**decision,"predicted_state":None,"decision":"abstain","attack_detected":False,
                  "uncertainty":{**decision["uncertainty"],"accepted":False,
                    "reason":"enterprise_evidence_contract:"+",".join(applicability["reasons"])}}
        # Keep a review candidate when only identity attribution is unresolved.
        # Missing modalities, stale data or model uncertainty cannot create one.
        unattributed=bool(base_attack_detected and applicability is not None and
            applicability["reasons"]==["identity_correlation_unverified_or_ambiguous"])
        timing=_timing(row,row["events"],evaluation_time_s,evaluation_clock_domain)
        results.append({
          "family_id":row["family_id"],"window_index":int(row["window_index"]),
          "state_distribution":{f"q{k}":float(v) for k,v in enumerate(proba)},
          **decision,
          "alert_decision":"confirmed" if decision["attack_detected"] else
              "candidate_unattributed" if unattributed else "no_alert",
          "unattributed_attack_candidate":unattributed,
          "state_estimate":{"q":f"q{decision['predicted_state']}" if decision["predicted_state"] is not None else None,
              "confidence":decision["uncertainty"]["confidence"],"margin":decision["uncertainty"]["margin"],
              "model_sha256":bundle.get("_runtime_model_sha256"),"observed_sources":sorted(present),
              "evidence":{"normalization_counts":row["normalization_counts"],
                  "identity_basis":row.get("correlation",{}).get("basis","unknown"),
                  "applicability":applicability,"native_outcomes":native_outcomes,
                  "authorization_outcomes":authorization_outcomes,"state_source_support":state_source_support},"timing":timing},
          "anomaly_score":float(features["anomaly_score"]),
          "detected_behaviors":techniques,
          "detected_behaviors_status":behavior_status,
          "observed_sources":sorted(present),
          "applicability":applicability,
          "native_outcomes":native_outcomes,
          "authorization_outcomes":authorization_outcomes,
          "state_source_support":state_source_support,
          "normalization_counts":row["normalization_counts"],
          "source_context":{k:float(v) for k,v in features.items() if k.startswith("source_")}
        })
    attach_transitions(results,bundle["transition_matrix"])
    return {"protocol_id":"lab02-r07-p1-p2-p3-source-trust-v4" if feature_schema_id=="r07" else "lab02-corporate-native-counts-v1",
            "feature_schema_id":feature_schema_id,
            "model_variant":variant,
            "behavior_claims":behavior_status,
            "data_kind":"runtime_observations_no_ground_truth",
            "model_sha256":bundle.get("_runtime_model_sha256"),
            "native_snapshot_sha256":native_evidence.snapshot_hash if native_evidence is not None else None,
            "authorization_admission":authorization_admission,
            "native_admission":native_admission,
            "q2_iam_admission":q2_admission,
            "window_count":len(results),"accepted":sum(x["decision"]=="accepted" for x in results),
            "abstained":sum(x["decision"]=="abstain" for x in results),
            "results":results}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--models",required=True)
    ap.add_argument("--input",required=True,help="JSONL windows; no labels or scenario fields")
    ap.add_argument("--output",required=True)
    ap.add_argument("--variant",choices=("P1","P2","P3"),default="P3",help="Frozen model variant; P3 alone uses the causal state filter")
    ap.add_argument("--enterprise-profile",help="JSON evidence contract; unresolved identity/source evidence causes abstention")
    ap.add_argument("--native-evidence-manifest",help="Explicit trusted collector snapshot; SHA256-pinned target-native captures, never client assertions")
    ap.add_argument("--q2-iam-capture",help="Optional raw BATCH capture directory; first-receipt polling streams are not supported by this loader")
    ap.add_argument("--q2-iam-manifest-sha256",help="Independent operator SHA256 pin for the raw IAM batch capture")
    ap.add_argument("--q2-calibration-artifact",help="External disjoint validation artifact, independently SHA-pinned by the schema2 profile")
    ap.add_argument("--evaluation-time-s",type=float,help="Optional decision time in the same run-relative clock as input windows")
    ap.add_argument("--evaluation-clock-domain",choices=["run_relative"])
    a=ap.parse_args()
    records=[json.loads(line) for line in Path(a.input).read_text().splitlines() if line.strip()]
    bundle=load_bundle(a.models)
    profile=json.loads(Path(a.enterprise_profile).read_text(encoding="utf-8")) if a.enterprise_profile else None
    if a.native_evidence_manifest and profile is None:
        raise ValueError("--native-evidence-manifest requires --enterprise-profile")
    native=load_native_evidence(a.native_evidence_manifest,profile) if a.native_evidence_manifest else None
    if bool(a.q2_iam_capture)!=bool(a.q2_iam_manifest_sha256):
        raise ValueError("q2 IAM capture and its independent SHA256 pin are required together")
    if (a.q2_iam_capture or a.q2_calibration_artifact) and profile is None:
        raise ValueError("q2 artifacts require --enterprise-profile with schema2 enrollment")
    iam=load_q2_iam_snapshot(a.q2_iam_capture,a.q2_iam_manifest_sha256,profile) if a.q2_iam_capture else None
    calibration=load_q2_calibration(a.q2_calibration_artifact,profile) if a.q2_calibration_artifact else None
    result=evaluate_windows(records,bundle,enterprise_profile=profile,
        evaluation_time_s=a.evaluation_time_s,evaluation_clock_domain=a.evaluation_clock_domain,
        native_evidence=native,variant=a.variant,q2_evidence=iam,q2_calibration=calibration)
    Path(a.output).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("protocol_id","window_count","accepted","abstained")},indent=2))
if __name__=="__main__":main()
