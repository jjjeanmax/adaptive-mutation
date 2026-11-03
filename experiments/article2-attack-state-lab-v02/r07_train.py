"""M8/M9 integrated r07 runner: train P1/P2/P3, validation thresholding, held-out test."""
import argparse,csv,hashlib,json,random
from collections import defaultdict
from pathlib import Path
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.multiclass import OneVsRestClassifier
from sklearn.metrics import confusion_matrix,precision_recall_fscore_support,f1_score
from r07_scenarios import ATTACKS
from r07_features import P1,P2,P3,vectorize_records
from r07_models import X,y_state,fit_state,transition_matrix,causal_filter,choose_threshold,evaluate,detection_delay

def split_families(records,seed):
 by=defaultdict(set)
 for r in records:by[r["scenario"]].add(r["family_id"])
 rng=random.Random(seed);out={"train":set(),"validation":set(),"test":set()}
 for sc,fs0 in sorted(by.items()):
  fs=sorted(fs0);rng.shuffle(fs);n=len(fs);a=max(1,int(n*.6));b=max(1,int(n*.2))
  if a+b>=n:a=n-2;b=1
  out["train"].update(fs[:a]);out["validation"].update(fs[a:a+b]);out["test"].update(fs[a+b:])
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
def run(dataset,outdir,seed=20261107):
 raw=read_jsonl(dataset); feats=vectorize_records(raw); ids=split_families(raw,seed)
 parts={k:[x for x in feats if x[0]["family_id"] in ids[k]] for k in ids}
 if any(not parts[k] for k in parts):raise ValueError("empty split")
 report={"protocol_id":"lab02-r07-p1-p2-p3-v1","data_kind":"synthetic_controlled_telemetry_fixture",
 "seed":seed,"counts":{"records":len(raw),"families":len(set(r["family_id"] for r in raw)),
 "scenarios":len(set(r["scenario"] for r in raw)),
 "split_records":{k:len(v) for k,v in parts.items()},
 "split_families":{k:len(v) for k,v in ids.items()}},
 "models":{}}
 models={};probs={};thresholds={}
 for name,cols in (("P1",P1),("P2",P2),("P3",P3)):
  m=fit_state(parts["train"],cols);models[name]=m
  pv=m.predict_proba(X(parts["validation"],cols));pt=m.predict_proba(X(parts["test"],cols))
  if name=="P3":
   trans=transition_matrix(parts["train"])
   pv=causal_filter(parts["validation"],pv,trans);pt=causal_filter(parts["test"],pt,trans)
  th=choose_threshold(parts["validation"],pv,.05);thresholds[name]=th;probs[name]=pt
  report["models"][name]={"feature_count":len(cols),"validation_threshold_fpr_max_0_05":float(th),
   "validation":evaluate(parts["validation"],pv,th),"test":evaluate(parts["test"],pt,th),
   "detection_delay":detection_delay(parts["test"],pt,th)}
 # Multi-label ATT&CK-informed behavior classifier trained on train, scored on held-out families.
 names=list(ATTACKS); ytr=[];yte=[]
 for r,f in parts["train"]:ytr.append([int(r["behavior_label"]==n) for n in names])
 for r,f in parts["test"]:yte.append([int(r["behavior_label"]==n) for n in names])
 clf=OneVsRestClassifier(LogisticRegression(max_iter=2000,class_weight="balanced",random_state=29))
 clf.fit(X(parts["train"],P3),np.asarray(ytr));yp=clf.predict(X(parts["test"],P3))
 pr,re,ff,sup=precision_recall_fscore_support(np.asarray(yte),yp,average="macro",zero_division=0)
 report["technique_classifier"]={"labels":[{"behavior":n,"attack_id":ATTACKS[n][0]} for n in names],
 "macro_precision":float(pr),"macro_recall":float(re),"macro_f1":float(ff)}
 # Paired bootstrap resamples complete families, not correlated windows.
 fams=sorted(ids["test"]);ixmap={f:[i for i,(r,x) in enumerate(parts["test"]) if r["family_id"]==f] for f in fams}
 rng=np.random.default_rng(seed);boot={}
 y=np.asarray([r["state_label"] for r,x in parts["test"]])
 for name in ("P2","P3"):
  vals=[]
  for _ in range(500):
   chosen=rng.choice(fams,len(fams),replace=True);ix=np.asarray([i for f in chosen for i in ixmap[f]],int)
   base=f1_score(y[ix],np.argmax(probs["P1"][ix],axis=1),labels=list(range(6)),average="macro",zero_division=0)
   comp=f1_score(y[ix],np.argmax(probs[name][ix],axis=1),labels=list(range(6)),average="macro",zero_division=0)
   vals.append(comp-base)
  boot[name]={"delta_macro_f1_vs_P1":float(np.mean(vals)),"ci95":[float(np.quantile(vals,.025)),float(np.quantile(vals,.975))],"replicates":500}
 report["paired_family_bootstrap"]=boot
 out=Path(outdir);out.mkdir(parents=True,exist_ok=False)
 (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
 with (out/"predictions.csv").open("w",newline="") as f:
  w=csv.writer(f);w.writerow(["family_id","scenario","window","q_true","P1_q","P2_q","P3_q","P1_attack_score","P2_attack_score","P3_attack_score"])
  for i,(r,x) in enumerate(parts["test"]):
   w.writerow([r["family_id"],r["scenario"],r["window_index"],r["state_label"],
    *[int(np.argmax(probs[n][i])) for n in ("P1","P2","P3")],
    *[float(1-probs[n][i,0]) for n in ("P1","P2","P3")]])
 manifest={"protocol_id":report["protocol_id"],"seed":seed,"dataset_sha256":sha(dataset),
 "code_sha256":{p.name:sha(p) for p in Path(__file__).parent.glob("r07_*.py")},
 "feature_sets":{"P1":P1,"P2":P2,"P3":P3},"split_family_ids":{k:sorted(v) for k,v in ids.items()}}
 (out/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
 (out/"run.log").write_text("Synthetic fixture benchmark completed. Not production validation.\n"+json.dumps(report["counts"],indent=2)+"\n")
 return report
def main():
 p=argparse.ArgumentParser();p.add_argument("--dataset",required=True);p.add_argument("--output",required=True);p.add_argument("--seed",type=int,default=20261107);a=p.parse_args()
 print(json.dumps(run(a.dataset,a.output,a.seed),indent=2))
if __name__=="__main__":main()
