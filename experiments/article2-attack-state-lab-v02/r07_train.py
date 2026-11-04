"""Integrated M0-M9 r07 training and independent-family evaluation."""
import argparse,csv,hashlib,json,random,platform,subprocess
from importlib.metadata import version
import joblib
from collections import defaultdict
from pathlib import Path
import numpy as np
from sklearn.metrics import precision_recall_fscore_support
from telemetry_adapter import normalize_events
from anomaly_model import RobustAnomalyModel
from technique_classifier import TechniqueClassifier
from uncertainty import calibrate_uncertainty,window_decision,observed_source_mask
from r07_scenarios import ATTACKS
from dataset_builder import stratified_family_split
from dataset_audit import audit_records
from context_augmentation import augment_training_context
from evaluation import evaluate_binary_attack,evaluate_multiclass
from r07_features import P1,P2_BASE,P2,P3,vectorize_records
from r07_models import X,y_state,fit_state,transition_matrix,initial_state_distribution,causal_filter,choose_threshold,evaluate,evaluate_decisions,detection_delay

def split_families(records,seed):
 by=defaultdict(set)
 for r in records:by[r["scenario"]].add(r["family_id"])
 rng=random.Random(seed);out={"train":set(),"validation":set(),"test":set()}
 for scenario,fams0 in sorted(by.items()):
  fams=sorted(fams0);rng.shuffle(fams);n=len(fams);a=max(1,int(n*.6));b=max(1,int(n*.2))
  if a+b>=n:a=n-2;b=1
  out["train"].update(fams[:a]);out["validation"].update(fams[a:a+b]);out["test"].update(fams[a+b:])
 assert not(out["train"]&out["validation"] or out["train"]&out["test"] or out["validation"]&out["test"])
 return out
def read_jsonl(path):
 rows=[json.loads(x) for x in Path(path).read_text().splitlines() if x.strip()]
 if not rows:raise ValueError("empty dataset")
 return rows
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
BENIGN_CALIBRATION_GROUPS=("ordinary_user","anonymous_public_client","high_legitimate_load",
 "approved_monitoring","approved_scanner","approved_vulnerability_scanning","qa_fuzzing",
 "api_automation","auth_retries")
def choose_threshold_context_aware(rows,proba,max_fpr=.05,max_group_fpr=.05):
    """Validation-only threshold selection with overall and benign subgroup FPR constraints."""
    y=(y_state(rows)>0).astype(int);score=1-proba[:,0]
    candidates=np.unique(np.r_[0.0,score,1.0,1.000001]);best=None
    benign=(y==0)
    for threshold in candidates:
        pred=(score>=threshold).astype(int)
        overall=float(np.mean(pred[benign])) if np.any(benign) else 0.0
        if overall>max_fpr:continue
        group_values={};valid=True
        for group in BENIGN_CALIBRATION_GROUPS:
            ix=np.asarray([r["scenario"]==group for r,f in rows],dtype=bool)
            ix &= benign
            if np.any(ix):
                value=float(np.mean(pred[ix]));group_values[group]=value
                if value>max_group_fpr:valid=False;break
        if not valid:continue
        recall=float(np.sum((pred==1)&(y==1))/max(1,np.sum(y==1)))
        candidate=(recall,-overall,float(threshold))
        if best is None or candidate>best[0]:best=(candidate,float(threshold),group_values)
    if best is None:
        return 1.000001,{"calibrated":False,"reason":"no_threshold_met_overall_and_subgroup_fpr_constraints"}
    return best[1],{"calibrated":True,"max_overall_fpr":max_fpr,"max_benign_subgroup_fpr":max_group_fpr,
      "validation_group_fpr":best[2],"validation_recall":best[0][0]}

def run(dataset,outdir,seed=20261107,*,augment_source_context=False):
 raw=read_jsonl(dataset)
 scenario_audit=audit_records(raw)
 # M0 validation and M1-M3 extraction are performed by vectorize_records.
 for r in raw:
  norm=normalize_events(r["events"])
  r["events"]=norm["events"]
 feats=vectorize_records(raw);ids=stratified_family_split(raw,seed=seed)
 parts={k:[x for x in feats if x[0]["family_id"] in ids[k]] for k in ids}
 if any(not parts[k] for k in parts):raise ValueError("empty split")
 fit_rows=parts["train"]
 augmentation={"enabled":False,"policy_id":"unaugmented-source-context-baseline",
   "original_training_rows":len(fit_rows),"augmented_training_rows":len(fit_rows),
   "validation_rows_augmented":0,"test_rows_augmented":0}
 if augment_source_context:
  fit_rows,augmentation=augment_training_context(parts["train"],training_family_ids=ids["train"],
      validation_family_ids=ids["validation"],test_family_ids=ids["test"])
 # M4: robust anomaly profile is fitted on benign TRAIN records only.
 anomaly=RobustAnomalyModel(P2_BASE).fit([f for r,f in fit_rows],
     [int(r["attack_binary"]) for r,f in fit_rows])
 for rows in parts.values():
  for r,f in rows:f["anomaly_score"]=anomaly.score_one(f)["anomaly_score"]
 if augment_source_context:
  for r,f in fit_rows:f["anomaly_score"]=anomaly.score_one(f)["anomaly_score"]
 report={"protocol_id":"lab02-r07-p1-p2-p3-source-trust-v4","data_kind":"synthetic_controlled_telemetry_fixture",
 "seed":seed,"counts":{"records":len(raw),"families":len(set(r["family_id"] for r in raw)),
 "scenarios":len(set(r["scenario"] for r in raw)),
 "split_records":{k:len(v) for k,v in parts.items()},
 "split_families":{k:len(v) for k,v in ids.items()}},"models":{},"scenario_audit":scenario_audit,
 "experiment_variant":"source-context-augmented-v1" if augment_source_context else "unaugmented-source-context-baseline",
 "source_context_augmentation":augmentation}
 models={};probs={};thresholds={};uncertainty_thresholds={};decisions_by_model={}
 transitions=transition_matrix(parts["train"]);initial_prior=initial_state_distribution(parts["train"])
 for name,cols in (("P1",P1),("P2",P2),("P3",P3)):
  m=fit_state(parts["train"] if name=="P1" else fit_rows,cols);models[name]=m
  pv=m.predict_proba(X(parts["validation"],cols));pt=m.predict_proba(X(parts["test"],cols))
  if name=="P3":
   pv=causal_filter(parts["validation"],pv,transitions,initial_prior);pt=causal_filter(parts["test"],pt,transitions,initial_prior)
  th,threshold_calibration=choose_threshold_context_aware(parts["validation"],pv,.05,.05);probs[name]=pt;thresholds[name]=th
  met=evaluate(parts["test"],pt,th)
  ybin=(y_state(parts["test"])>0).astype(int)
  met["m9_binary_crosscheck"]=evaluate_binary_attack(ybin,1-pt[:,0],th)
  met["m9_state_crosscheck"]=evaluate_multiclass(y_state(parts["test"]),np.argmax(pt,axis=1))
  validation_masks=[observed_source_mask(row) for row,f in parts["validation"]]
  calibration=calibrate_uncertainty(pv,y_state(parts["validation"]),validation_masks,
      max_selective_risk=.10,min_coverage=.70,min_sources=1)
  uncertainty_thresholds[name]=calibration
  masks=[observed_source_mask(row) for row,f in parts["test"]]
  decisions=[window_decision(p,mask,th,calibration) for p,mask in zip(pt,masks)]
  decisions_by_model[name]=decisions
  accepted=[i for i,d in enumerate(decisions) if d["decision"]=="accepted"]
  met["runtime_decisions"]=evaluate_decisions(parts["test"],pt,th,decisions)
  met["uncertainty"]={"coverage":len(accepted)/max(1,len(decisions)),
   "accepted_accuracy":float(np.mean([int(np.argmax(pt[i])==int(parts["test"][i][0]["state_label"])) for i in accepted])) if accepted else None,
   "abstentions":len(decisions)-len(accepted),"validation_calibration":calibration,
   "status":"calibrated" if calibration["calibrated"] else "failed_closed_uncalibrated"}
  subgroup_metrics={}
  for subgroup in ("anonymous_public_client","approved_scanner","approved_vulnerability_scanning","qa_fuzzing","api_automation","approved_source_offscope_activity"):
   selected=[i for i,(r0,f0) in enumerate(parts["test"]) if r0["scenario"]==subgroup]
   if selected:
    subgroup_rows=[parts["test"][i] for i in selected]
    yt=(y_state(subgroup_rows)>0).astype(int)
    ys=1-pt[selected,0];yp=(ys>=th).astype(int)
    tn,fp,fn,tp=__import__("sklearn.metrics",fromlist=["confusion_matrix"]).confusion_matrix(yt,yp,labels=[0,1]).ravel()
    subgroup_metrics[subgroup]={"windows":len(selected),"attack_recall":float(tp/max(1,tp+fn)),
      "benign_fpr":float(fp/max(1,fp+tn)),
      "authorized_test_context_fraction":float(np.mean([x[1]["source_authorized_test_fraction"] for x in subgroup_rows])),
      "unknown_external_context_fraction":float(np.mean([x[1]["source_untrusted_external_fraction"] for x in subgroup_rows])),
      "allowlisted_fraction":float(np.mean([x[1]["source_allowlisted_fraction"] for x in subgroup_rows])),
      "corporate_vpn_fraction":float(np.mean([x[1]["source_corporate_vpn_fraction"] for x in subgroup_rows])),
      "ticket_active_fraction":float(np.mean([x[1]["source_ticket_active_fraction"] for x in subgroup_rows])),
      "scope_match_fraction":float(np.mean([x[1]["source_scope_match_fraction"] for x in subgroup_rows])),
      "window_valid_fraction":float(np.mean([x[1]["source_window_valid_fraction"] for x in subgroup_rows])),
      "runtime_decisions":evaluate_decisions(subgroup_rows,pt[selected],th,[decisions[i] for i in selected])}
  scenario_metrics={}
  for scenario in sorted({r["scenario"] for r,f in parts["test"]}):
   selected=[i for i,(r,f) in enumerate(parts["test"]) if r["scenario"]==scenario]
   scenario_rows=[parts["test"][i] for i in selected]
   scenario_decisions=[decisions[i] for i in selected]
   scenario_metrics[scenario]={"raw":evaluate(scenario_rows,pt[selected],th),
      "runtime_decisions":evaluate_decisions(scenario_rows,pt[selected],th,scenario_decisions),
      "runtime_detection_delay":detection_delay(scenario_rows,pt[selected],th,scenario_decisions)}
  report["models"][name]={"feature_count":len(cols),"validation_threshold_fpr_max_0_05":float(th),"threshold_calibration":threshold_calibration,
   "test":met,"detection_delay":detection_delay(parts["test"],pt,th),
   "runtime_detection_delay":detection_delay(parts["test"],pt,th,decisions),
   "source_context_subgroups":subgroup_metrics,"scenario_metrics":scenario_metrics}
 # M5: multilabel ATT&CK classifier; taxonomy is a label dictionary, telemetry is training data.
 classifier=TechniqueClassifier(P3)
 labels=classifier.labels
 ytr=np.asarray([[int(label in r.get("behavior_labels",([r["behavior_label"]] if r.get("behavior_label") else []))) for label in labels] for r,f in fit_rows])
 yval=np.asarray([[int(label in r.get("behavior_labels",([r["behavior_label"]] if r.get("behavior_label") else []))) for label in labels] for r,f in parts["validation"]])
 yte=np.asarray([[int(label in r.get("behavior_labels",([r["behavior_label"]] if r.get("behavior_label") else []))) for label in labels] for r,f in parts["test"]])
 classifier.fit([f for r,f in fit_rows],ytr)
 technique_calibration=classifier.calibrate_thresholds([f for r,f in parts["validation"]],yval,max_fpr=.01,min_benign=100)
 # predict_one emits only positives; reconstruct the full fixed-width vector.
 ypred_full=[]
 for r,f in parts["test"]:
  pred={x["behavior"] for x in classifier.predict_one(f)}
  ypred_full.append([int(label in pred) for label in labels])
 ypred=np.asarray(ypred_full)
 pr,re,ff,sup=precision_recall_fscore_support(yte,ypred,average="macro",zero_division=0)
 per_p,per_r,per_f,per_s=precision_recall_fscore_support(yte,ypred,average=None,zero_division=0)
 per_behavior=[]
 for j,meta in enumerate(classifier.taxonomy["mappings"]):
  tn,fp,fn,tp=__import__("sklearn.metrics",fromlist=["confusion_matrix"]).confusion_matrix(yte[:,j],ypred[:,j],labels=[0,1]).ravel()
  per_behavior.append({"behavior":meta["behavior"],"attack_ids":meta.get("attack_ids",[]),
   "mapping_status":meta.get("mapping_status"),"threshold":float(classifier.thresholds[j]),"validation_calibration":technique_calibration[j],
   "support_positive":int(per_s[j]),"tp":int(tp),"fp":int(fp),"fn":int(fn),"tn":int(tn),
   "precision":float(per_p[j]),"recall":float(per_r[j]),"f1":float(per_f[j])})
 composite={}
 for scenario in ("mixed_low_rate_attack","approved_source_offscope_activity"):
  selected=[i for i,(r0,f0) in enumerate(parts["test"]) if r0["scenario"]==scenario]
  if selected:
   exact=0;component={}
   for i in selected:
    expected=set(parts["test"][i][0].get("behavior_labels",[]))
    predicted={label for label,j in zip(labels,range(len(labels))) if ypred[i,j]==1}
    exact+=int(expected==predicted)
   expected_labels=sorted({label for i in selected for label in parts["test"][i][0].get("behavior_labels",[])})
   for label in expected_labels:
    j=labels.index(label);pos=[i for i in selected if label in parts["test"][i][0].get("behavior_labels",[])]
    component[label]={"support":len(pos),"recall":float(sum(ypred[i,j] for i in pos)/max(1,len(pos)))}
   composite[scenario]={"windows":len(selected),"exact_label_set_accuracy":float(exact/len(selected)),
    "component_metrics":component}
 report["technique_classifier"]={"labels":[{"behavior":x["behavior"],"attack_ids":x.get("attack_ids",[]),
   "mapping_status":x.get("mapping_status"),"conditional_candidates":x.get("conditional_candidates",[])}
   for x in classifier.taxonomy["mappings"]],
  "thresholds":{label:float(classifier.thresholds[j]) for j,label in enumerate(labels)},
  "validation_calibration":technique_calibration,"macro_precision":float(pr),"macro_recall":float(re),
  "macro_f1":float(ff),"per_behavior":per_behavior,"composite_scenarios":composite}
 # M9: paired bootstrap by complete held-out family, not by correlated windows.
 fams=sorted(ids["test"]);index={f:[i for i,(r,x) in enumerate(parts["test"]) if r["family_id"]==f] for f in fams}
 rng=np.random.default_rng(seed);boot={};truth=y_state(parts["test"])
 from sklearn.metrics import f1_score
 for candidate,baseline in (("P2","P1"),("P3","P1"),("P3","P2")):
  vals=[]
  for _ in range(500):
   sampled=rng.choice(fams,len(fams),replace=True);ix=np.asarray([i for f in sampled for i in index[f]],int)
   a=f1_score(truth[ix],np.argmax(probs[baseline][ix],axis=1),labels=list(range(6)),average="macro",zero_division=0)
   b=f1_score(truth[ix],np.argmax(probs[candidate][ix],axis=1),labels=list(range(6)),average="macro",zero_division=0)
   vals.append(b-a)
  boot[candidate+"_vs_"+baseline]={"delta_macro_f1":float(np.mean(vals)),"ci95":[float(np.quantile(vals,.025)),float(np.quantile(vals,.975))],"replicates":500}
 report["paired_family_bootstrap"]=boot
 report["metric_semantics"]={"legacy_test_metrics":"raw predictions before abstention; not deployed alert metrics",
   "runtime_decisions":"shared inference policy: state must be accepted and attack score must meet threshold",
   "state_abstention":"included as a seventh confusion-matrix column and a missed state in full-support recall/F1",
   "binary_abstention":"no alert; an attack abstention is a false negative, benign abstention is reported separately",
   "bootstrap":"raw state Macro-F1, before abstention; not a confidence interval for deployed alert performance"}
 out=Path(outdir);out.mkdir(parents=True,exist_ok=False)
 joblib.dump({"state_models":models,"anomaly_model":anomaly,"technique_classifier":classifier,"transition_matrix":transitions,"initial_state_prior":initial_prior,"attack_thresholds":thresholds,"uncertainty_thresholds":uncertainty_thresholds,"feature_sets":{"P1":P1,"P2":P2,"P3":P3},"source_context_augmentation":augmentation},out/"models.joblib")
 report["models_sha256"]=sha(out/"models.joblib")
 (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
 with (out/"predictions.csv").open("w",newline="") as f:
  w=csv.writer(f);w.writerow(["family_id","scenario","window","q_true","P1_q","P2_q","P3_q"]+
    [name+suffix for name in ("P1","P2","P3") for suffix in ("_decision","_runtime_q","_attack_score","_attack_threshold","_attack_detected")])
  for i,(r,x) in enumerate(parts["test"]):
   w.writerow([r["family_id"],r["scenario"],r["window_index"],r["state_label"],*[int(np.argmax(probs[n][i])) for n in ("P1","P2","P3")]]+
    [decisions_by_model[name][i][key] for name in ("P1","P2","P3")
     for key in ("decision","predicted_state","attack_score","attack_threshold","attack_detected")])
 manifest={"protocol_id":report["protocol_id"],"seed":seed,"dataset_sha256":sha(dataset),
  "experiment_variant":report["experiment_variant"],"source_context_augmentation":augmentation,
  "code_sha256":{p.name:sha(p) for p in sorted(Path(__file__).parent.glob("*.py"))},
  "protocol_sha256":sha(Path(__file__).parent/"R07_PROTOCOL.json"),
  "taxonomy_sha256":sha(Path(__file__).parent/"config"/"behavior_taxonomy_r07.json"),
  "models_sha256":sha(out/"models.joblib"),
  "feature_sets":{"P1":P1,"P2":P2,"P3":P3},"split_family_ids":{k:sorted(v) for k,v in ids.items()},
  "environment":{"python":platform.python_version(),"platform":platform.platform(),
    "packages":{name:version(name) for name in ("numpy","scipy","scikit-learn","joblib","threadpoolctl")}}}
 try:
  git_dir=Path(__file__).resolve().parent
  manifest["git"]={"head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=git_dir,text=True,stderr=subprocess.DEVNULL).strip(),
   "dirty":bool(subprocess.check_output(["git","status","--porcelain"],cwd=git_dir,text=True,stderr=subprocess.DEVNULL).strip())}
 except (OSError,subprocess.CalledProcessError):
  manifest["git"]={"head":None,"dirty":None,"reason":"git_metadata_unavailable"}
 (out/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
 (out/"run.log").write_text("Synthetic controlled telemetry benchmark; not production validation.\n"+json.dumps(report["counts"],indent=2)+"\n")
 return report
def main():
 p=argparse.ArgumentParser();p.add_argument("--dataset",required=True);p.add_argument("--output",required=True);p.add_argument("--seed",type=int,default=20261107)
 p.add_argument("--augment-source-context",action="store_true",help="fit P2/P3/M5 on fixed TRAIN-only source-context variants; retain P1 baseline")
 a=p.parse_args()
 print(json.dumps(run(a.dataset,a.output,a.seed,augment_source_context=a.augment_source_context),indent=2))
if __name__=="__main__":main()
