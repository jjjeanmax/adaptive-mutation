"""Inference-only r07 evaluator runtime for EVE-NG/Zeek/Suricata observations.

Input JSONL records: {family_id, window_index, events:[normalized observations]}.
Ground truth, scenario identifiers and labels are forbidden at runtime.
"""
from __future__ import annotations
import argparse, json
from pathlib import Path
import joblib
import numpy as np
from telemetry_adapter import normalize_events
from r07_features import vectorize_records, P3
from r07_models import X, causal_filter
from uncertainty import assess_uncertainty

FORBIDDEN={"scenario","state_label","attack_binary","behavior_label","behavior_labels",
           "attack_id","attack_ids","attack_mapping_status","ground_truth","q_true","truth"}

def load_bundle(path):
    bundle=joblib.load(path)
    required={"state_models","anomaly_model","technique_classifier","transition_matrix",
              "initial_state_prior","attack_thresholds","uncertainty_thresholds","feature_sets"}
    missing=required-set(bundle)
    if missing: raise ValueError(f"model bundle missing keys: {sorted(missing)}")
    if tuple(bundle["feature_sets"]["P3"])!=tuple(P3):
        raise ValueError("runtime feature schema does not match trained P3 schema")
    return bundle

def evaluate_windows(records,bundle):
    if not records: raise ValueError("no windows supplied")
    for i,r in enumerate(records):
        if FORBIDDEN.intersection(r):
            raise ValueError(f"ground-truth field present in runtime input window {i}")
        if "family_id" not in r or "window_index" not in r or "events" not in r:
            raise ValueError(f"window {i} must contain family_id, window_index and events")
        norm=normalize_events(r["events"])
        r["events"]=norm["events"]
        r["available_sources"]=norm["available_sources"]
    rows=vectorize_records(records)
    anomaly=bundle["anomaly_model"]
    for row,features in rows:
        features["anomaly_score"]=float(anomaly.score_one(features)["anomaly_score"])
    x=X(rows,P3)
    state_model=bundle["state_models"]["P3"]
    probabilities=state_model.predict_proba(x)
    probabilities=causal_filter(rows,probabilities,bundle["transition_matrix"],
                                bundle["initial_state_prior"])
    classifier=bundle["technique_classifier"]
    technique_classifier=[]
    for row,features in rows:
        technique_classifier.append(classifier.predict_one(features))
    threshold=float(bundle["attack_thresholds"]["P3"])
    uncertainty_cfg=bundle["uncertainty_thresholds"]["P3"]
    results=[]
    for i,((row,features),proba,techniques) in enumerate(zip(rows,probabilities,technique_classifier)):
        present={e.get("source") for e in row["events"]}
        mask={s:s in present for s in ("http","waf","api","auth","dns","flow",
                                         "application","endpoint","infrastructure")}
        decision=assess_uncertainty(proba,mask,
            min_confidence=uncertainty_cfg["min_confidence"],
            min_margin=uncertainty_cfg["min_margin"],
            min_sources=uncertainty_cfg["min_sources"])
        attack_score=float(1.0-proba[0])
        accepted=bool(decision["accepted"])
        results.append({
          "family_id":row["family_id"],"window_index":int(row["window_index"]),
          "state_distribution":{f"q{k}":float(v) for k,v in enumerate(proba)},
          "predicted_state":int(np.argmax(proba)) if accepted else None,
          "decision":"accepted" if accepted else "abstain",
          "uncertainty":decision,
          "attack_score":attack_score,"attack_threshold":threshold,
          "attack_detected":bool(accepted and attack_score>=threshold),
          "anomaly_score":float(features["anomaly_score"]),
          "detected_behaviors":techniques,
          "observed_sources":sorted(present),
          "source_context":{k:float(v) for k,v in features.items() if k.startswith("source_")}
        })
    return {"protocol_id":"lab02-r07-p1-p2-p3-source-trust-v4",
            "data_kind":"runtime_observations_no_ground_truth",
            "window_count":len(results),"accepted":sum(x["decision"]=="accepted" for x in results),
            "abstained":sum(x["decision"]=="abstain" for x in results),
            "results":results}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--models",required=True)
    ap.add_argument("--input",required=True,help="JSONL windows; no labels or scenario fields")
    ap.add_argument("--output",required=True)
    a=ap.parse_args()
    records=[json.loads(line) for line in Path(a.input).read_text().splitlines() if line.strip()]
    bundle=load_bundle(a.models)
    result=evaluate_windows(records,bundle)
    Path(a.output).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("protocol_id","window_count","accepted","abstained")},indent=2))
if __name__=="__main__":main()
