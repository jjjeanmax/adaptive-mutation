"""Train/evaluate r07 P2/P3 from a labeled JSONL window dataset.

Input JSONL record: {family_id, state_label, attack_binary, behavior_labels:[...],
 events:[normalized source events]}. No scenario/family/labels are passed to features.
Split is by family before fitting. Output is a new directory; never overwrites.
"""
from __future__ import annotations
import argparse, json
from pathlib import Path
import numpy as np
from telemetry_adapter import normalize_events
from behavior_features import extract_behavior_features
from sequence_model import extract_sequence_features
from session_analysis import analyze_sessions
from anomaly_model import RobustAnomalyModel
from technique_classifier import TechniqueClassifier
from state_estimator import estimate_state
from uncertainty import assess_uncertainty
from dataset_builder import split_by_family
from evaluation import evaluate_binary_attack, evaluate_multiclass

def vectorize(record):
    events=record["events"]
    b=extract_behavior_features(events)
    s=extract_sequence_features(events)
    sessions=analyze_sessions(events)
    session_count=len(sessions)
    new_routes=sum(len(x["new_routes"]) for x in sessions)
    outside=sum(len(x["routes_outside_declared_scope"]) for x in sessions)
    return {**b, "sequence_length":s["sequence_length"],
      "unique_transition_count":s["unique_transition_count"],
      "repeated_transition_fraction":s["repeated_transition_fraction"],
      "ngram2_unique":s["ngram_counts"]["2"]["unique"],
      "ngram3_unique":s["ngram_counts"]["3"]["unique"],
      "inter_event_gap_mean_s":s["inter_event_gap_mean_s"] or 0.0,
      "session_count":session_count,"session_new_routes":new_routes,
      "session_outside_scope":outside}

FEATURES=("event_count","http_event_count","route_diversity","new_route_count",
"new_route_fraction","method_entropy_bits","route_entropy_bits","status_entropy_bits",
"status_4xx_fraction","status_5xx_fraction","post_fraction","object_diversity",
"new_object_count","auth_attempts","auth_failures","target_diversity","rate_per_s",
"sequence_length","unique_transition_count","repeated_transition_fraction",
"ngram2_unique","ngram3_unique","inter_event_gap_mean_s","session_count",
"session_new_routes","session_outside_scope","duration_s",
"flow_event_count","flow_host_diversity","flow_port_diversity","flow_ports_per_host",
"flow_hosts_per_port","flow_port_entropy_bits","endpoint_event_count",
"endpoint_target_diversity","endpoint_object_diversity","endpoint_external_target_fraction")

def load_jsonl(path):
    rows=[]
    for line_no,line in enumerate(Path(path).read_text().splitlines(),1):
        if not line.strip(): continue
        try: row=json.loads(line)
        except json.JSONDecodeError as e: raise ValueError(f"invalid JSONL line {line_no}") from e
        required={"family_id","state_label","attack_binary","behavior_labels","events"}
        if required-row.keys(): raise ValueError(f"line {line_no}: missing {sorted(required-row.keys())}")
        if not 0<=int(row["state_label"])<=5 or int(row["attack_binary"]) not in (0,1): raise ValueError(f"line {line_no}: invalid labels")
        rows.append(row)
    if not rows: raise ValueError("empty dataset")
    return rows

def run(dataset, output, seed):
    out=Path(output); out.mkdir(parents=True,exist_ok=False)
    records=load_jsonl(dataset); split=split_by_family(records,seed=seed)
    vectors={k:[vectorize(r) for r in split["records"][k]] for k in ("train","validation","test")}
    labels={k:[r["behavior_labels"] for r in split["records"][k]] for k in vectors}
    attack={k:[int(r["attack_binary"]) for r in split["records"][k]] for k in vectors}
    states={k:[int(r["state_label"]) for r in split["records"][k]] for k in vectors}
    taxonomy=Path(__file__).parent/"config/behavior_taxonomy_r07.json"
    clf=TechniqueClassifier(FEATURES,taxonomy_path=taxonomy).fit(vectors["train"],labels["train"])
    anomaly=RobustAnomalyModel(FEATURES).fit(vectors["train"],attack["train"])
    # Thresholds are fixed before test evaluation; validation is reported separately.
    def predict(part):
        technique=[clf.predict_one(row) for row in vectors[part]]
        anomaly_rows=anomaly.score(vectors[part])
        p_attack=[min(1.0,max([x["score"] for x in t],default=0.0)) for t in technique]
        p_anom=[min(1.0,x["anomaly_score"]/14.0) for x in anomaly_rows]
        p_comb=[1-(1-a)*(1-b) for a,b in zip(p_attack,p_anom)]
        state_pred=[]
        for t,a in zip(technique,anomaly_rows):
            est=estimate_state(t,a["anomaly_score"])
            state_pred.append(est["predicted_state"] if est["predicted_state"] is not None else 0)
        return {"techniques":technique,"anomaly":anomaly_rows,"p_attack":p_comb,"state_prediction":state_pred}
    val=predict("validation"); test=predict("test")
    report={"schema_version":1,"purpose":"controlled r07 implementation benchmark; not production validation",
      "seed":seed,"split_families":split["families"],"counts":{k:len(v) for k,v in split["records"].items()},
      "features":list(FEATURES),
      "validation":{"binary":evaluate_binary_attack(attack["validation"],val["p_attack"]),
                    "state":evaluate_multiclass(states["validation"],val["state_prediction"])},
      "test":{"binary":evaluate_binary_attack(attack["test"],test["p_attack"]),
              "state":evaluate_multiclass(states["test"],test["state_prediction"])},
      "limitations":["ATT&CK is a taxonomy, not the source of telemetry labels.",
       "Synthetic or fixture data results do not establish real-world generalization.",
       "Anomaly score is not a calibrated attack probability; combined score requires calibration before operational use.",
       "State mapping is a heuristic mapping and must be validated against the article-2 reference labels."]}
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    (out/"predictions.json").write_text(json.dumps({"validation":val,"test":test},indent=2)+"\n")
    return report

def main():
    p=argparse.ArgumentParser(); p.add_argument("--dataset",required=True); p.add_argument("--output",required=True); p.add_argument("--seed",type=int,default=20261107)
    a=p.parse_args(); r=run(a.dataset,a.output,a.seed); print(json.dumps({"output":a.output,"counts":r["counts"],"test":r["test"]},indent=2))
if __name__=="__main__": main()
