#!/usr/bin/env python3
"""External capture-held-out flow benchmark on CTU-IDSEVAL-6.

Network-flow-only external stress test. It does NOT evaluate q0-q5, HTTP/API,
identity, endpoint inference, or production-company effectiveness. Labels are
the dataset's high-level rule-derived flow labels.
"""
from __future__ import annotations
import argparse, csv, json, math, statistics, urllib.request, zipfile, hashlib
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support, accuracy_score

URL = "https://zenodo.org/records/21027042/files/zeek.zip?download=1"
FEATURES = (
 "flow_count","dst_host_diversity","dst_port_diversity","protocol_diversity",
 "service_diversity","conn_state_diversity","duration_mean","duration_std",
 "orig_bytes_sum","resp_bytes_sum","orig_pkts_sum","resp_pkts_sum",
 "failed_conn_fraction","syn_history_fraction","dst_port_entropy",
 "bytes_per_flow","packets_per_flow","out_in_byte_ratio"
)

def num(v):
 try: return 0.0 if v in ("-","(empty)","",None) else float(v)
 except (TypeError,ValueError): return 0.0

def parse_zeek_file(path):
 fields=None; rows=[]
 with open(path,"r",encoding="utf-8",errors="replace") as f:
  for line in f:
   if line.startswith("#fields"):
    fields=line.rstrip("\n").split("\t")[1:]; continue
   if line.startswith("#") or not line.strip() or fields is None: continue
   vals=line.rstrip("\n").split("\t")
   if len(vals)==len(fields): rows.append(dict(zip(fields,vals)))
 return rows if fields and "label" in fields and "id.orig_h" in fields else []

def entropy(values):
 c=Counter(values); n=sum(c.values())
 return -sum((v/n)*math.log2(v/n) for v in c.values()) if n else 0.0

def capture_windows(capture,rows,window_s=1):
 grouped=defaultdict(list)
 for r in rows:
  if r.get("label","").strip() not in {"Benign","Malicious"}: continue
  # Source IP is used only as a grouping key; never enters the feature vector.
  grouped[(r.get("id.orig_h","unknown"),int(num(r.get("ts"))//window_s))].append(r)
 out=[]; mixed=0
 for (_, _),flows in grouped.items():
  labels={r.get("label") for r in flows}
  if len(labels)!=1: mixed+=1; continue
  dst=[r.get("id.resp_h","-") for r in flows]
  ports=[r.get("id.resp_p","-") for r in flows if r.get("id.resp_p") not in {"-","(empty)",""}]
  protos=[r.get("proto","-") for r in flows]
  services=[r.get("service","-") for r in flows]
  states=[r.get("conn_state","-") for r in flows]
  durations=[num(r.get("duration")) for r in flows]
  ob=[num(r.get("orig_bytes")) for r in flows]; rb=[num(r.get("resp_bytes")) for r in flows]
  op=[num(r.get("orig_pkts")) for r in flows]; rp=[num(r.get("resp_pkts")) for r in flows]
  hist=[r.get("history","") for r in flows]
  so,sr=sum(ob),sum(rb)
  x={
   "flow_count":len(flows),"dst_host_diversity":len(set(dst)),
   "dst_port_diversity":len(set(ports)),"protocol_diversity":len(set(protos)),
   "service_diversity":len(set(services)),"conn_state_diversity":len(set(states)),
   "duration_mean":statistics.mean(durations) if durations else 0.0,
   "duration_std":statistics.pstdev(durations) if len(durations)>1 else 0.0,
   "orig_bytes_sum":so,"resp_bytes_sum":sr,"orig_pkts_sum":sum(op),"resp_pkts_sum":sum(rp),
   "failed_conn_fraction":sum(s in {"S0","REJ","RSTO","RSTR","OTH"} for s in states)/max(1,len(states)),
   "syn_history_fraction":sum(str(h).startswith("S") for h in hist)/max(1,len(hist)),
   "dst_port_entropy":entropy(ports),"bytes_per_flow":(so+sr)/max(1,len(flows)),
   "packets_per_flow":(sum(op)+sum(rp))/max(1,len(flows)),
   "out_in_byte_ratio":so/max(1.0,sr)
  }
  out.append({"capture":capture,"label":int(next(iter(labels))=="Malicious"),"features":x,"flow_count":len(flows)})
 return out,mixed

def load_archive(archive,window_s=1):
 samples=[]; capture_stats={}; mixed_total=0
 with zipfile.ZipFile(archive) as z:
  names=[n for n in z.namelist() if n.lower().endswith((".log",".zeek",".tsv"))]
  for name in names:
   tmp=Path("/tmp")/("ctu_"+Path(name).name)
   with z.open(name) as src,open(tmp,"wb") as dst: dst.write(src.read())
   raw=parse_zeek_file(tmp)
   if raw:
    rows,mixed=capture_windows(Path(name).name,raw,window_s=window_s)
    if rows:
     samples.extend(rows); mixed_total+=mixed
     capture_stats[Path(name).name]={"raw_flows":len(raw),"windows":len(rows),
      "benign":sum(x["label"]==0 for x in rows),"malicious":sum(x["label"]==1 for x in rows),
      "mixed_windows_excluded":mixed}
   tmp.unlink(missing_ok=True)
 if len(capture_stats)<3: raise RuntimeError(f"expected >=3 labeled capture files, found {len(capture_stats)}")
 return samples,capture_stats,mixed_total

def evaluate(archive,out,window_s=1,target_fpr=0.01):
 rows,stats,mixed=load_archive(archive,window_s=window_s)
 captures=sorted(stats)
 y=[];pred=[];cal_pred=[];scores=[];folds=[]
 # Leave-one-complete-capture-out. No random flow split and no capture/IP/time identifiers as features.
 for held in captures:
  train=[r for r in rows if r["capture"]!=held]
  test=[r for r in rows if r["capture"]==held]
  if len({r["label"] for r in train})<2 or not test: continue
  xtr=np.asarray([[r["features"][k] for k in FEATURES] for r in train],float)
  ytr=np.asarray([r["label"] for r in train],int)
  xte=np.asarray([[r["features"][k] for k in FEATURES] for r in test],float)
  yte=np.asarray([r["label"] for r in test],int)
  # Cross-fitted calibration: each training capture is scored by a model that
  # did not train on that capture. Only out-of-fold BENIGN scores set threshold.
  benign_oof=[]
  benign_oof_by_capture=defaultdict(list)
  train_captures=sorted({r["capture"] for r in train})
  for cal_capture in train_captures:
   inner_train=[r for r in train if r["capture"]!=cal_capture]
   inner_cal=[r for r in train if r["capture"]==cal_capture and r["label"]==0]
   if len({r["label"] for r in inner_train})<2 or not inner_cal: continue
   xi=np.asarray([[r["features"][k] for k in FEATURES] for r in inner_train],float)
   yi=np.asarray([r["label"] for r in inner_train],int)
   xc=np.asarray([[r["features"][k] for k in FEATURES] for r in inner_cal],float)
   inner=make_pipeline(StandardScaler(),LogisticRegression(max_iter=3000,class_weight="balanced",C=0.2))
   inner.fit(xi,yi)
   oof_scores=inner.predict_proba(xc)[:,1].tolist()
   benign_oof.extend(oof_scores)
   benign_oof_by_capture[cal_capture].extend(oof_scores)
  if len(benign_oof)>=100:
   # Do not pool away capture-specific score shifts. Accept a threshold only
   # when every independent benign calibration capture stays within target.
   max_fp=int(np.floor(target_fpr*len(benign_oof)))
   ordered=np.sort(np.asarray(benign_oof,dtype=float))
   boundary=ordered[len(ordered)-max_fp-1]
   candidate=float(np.nextafter(boundary,np.inf))
   capture_fpr={name:float(np.mean(np.asarray(scores)>=candidate))
                for name,scores in benign_oof_by_capture.items() if scores}
   failing={name:value for name,value in capture_fpr.items() if value>target_fpr}
   if failing:
    threshold=1.000001
    calibration={"benign_oof_windows":len(benign_oof),"target_fpr":target_fpr,
      "threshold":threshold,"calibrated":False,
      "reason":"cross_capture_benign_score_shift_exceeds_target_fpr",
      "candidate_threshold":candidate,"calibration_capture_fpr":capture_fpr,
      "failing_calibration_captures":failing,"decision":"abstain"}
   else:
    threshold=candidate
    calibration={"benign_oof_windows":len(benign_oof),"target_fpr":target_fpr,
      "threshold":threshold,"calibrated":True,"calibration_capture_fpr":capture_fpr}
  else:
   threshold=1.000001
   calibration={"benign_oof_windows":len(benign_oof),"target_fpr":target_fpr,
      "threshold":threshold,"calibrated":False,
      "reason":"insufficient_independent_benign_calibration_windows","decision":"abstain"}
  model=make_pipeline(StandardScaler(),LogisticRegression(max_iter=3000,class_weight="balanced",C=0.2))
  model.fit(xtr,ytr); prob=model.predict_proba(xte)[:,1]
  yp_fixed=(prob>=0.5).astype(int); yp_cal=(prob>=threshold).astype(int)
  y.extend(yte.tolist()); pred.extend(yp_fixed.tolist()); cal_pred.extend(yp_cal.tolist()); scores.extend(prob.tolist())
  tn,fp,fn,tp=confusion_matrix(yte,yp_fixed,labels=[0,1]).ravel()
  p,r,f,s=precision_recall_fscore_support(yte,yp_fixed,labels=[0,1],zero_division=0)
  tn2,fp2,fn2,tp2=confusion_matrix(yte,yp_cal,labels=[0,1]).ravel()
  p2,r2,f2,s2=precision_recall_fscore_support(yte,yp_cal,labels=[0,1],zero_division=0)
  folds.append({"held_out_capture":held,"windows":len(test),"benign":int((yte==0).sum()),
   "malicious":int((yte==1).sum()),"calibration_status":"calibrated" if calibration["calibrated"] else "abstain",
   "abstained_windows":0 if calibration["calibrated"] else len(test),
   "fixed_0_5":{"accuracy":float(accuracy_score(yte,yp_fixed)),"precision_malicious":float(p[1]),
    "recall_malicious":float(r[1]),"f1_malicious":float(f[1]),
    "fpr":float(fp/max(1,fp+tn)) if tn+fp else None,
    "confusion":{"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp)}},
   "crossfit_calibrated":{"accuracy":float(accuracy_score(yte,yp_cal)),"precision_malicious":float(p2[1]),
    "recall_malicious":float(r2[1]),"f1_malicious":float(f2[1]),
    "fpr":float(fp2/max(1,fp2+tn2)) if tn2+fp2 else None,
    "threshold":threshold,"calibration":calibration,
    "confusion":{"tn":int(tn2),"fp":int(fp2),"fn":int(fn2),"tp":int(tp2)}}})
 if not y: raise RuntimeError("no valid capture-held-out folds")
 tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
 p,r,f,s=precision_recall_fscore_support(y,pred,labels=[0,1],zero_division=0)
 tn2,fp2,fn2,tp2=confusion_matrix(y,cal_pred,labels=[0,1]).ravel()
 p2,r2,f2,s2=precision_recall_fscore_support(y,cal_pred,labels=[0,1],zero_division=0)
 report={
  "protocol_id":"ctu-idseval6-leave-one-capture-out-v1",
  "dataset":"CTU-IDSEVAL-6","dataset_url":"https://zenodo.org/records/21027042",
  "task":"binary malicious-vs-benign network-flow window classification only",
  "window_seconds":window_s,"target_calibration_fpr":target_fpr,"grouping":f"source IP + fixed {window_s}-second window; source IP used only as group key, not a feature",
  "split":"leave-one-complete-capture-out; no random flow-level split",
  "features":list(FEATURES),"excluded_fields":["source/destination IP","UID","timestamp","capture filename","label","detailedlabel"],
  "labels":"only homogeneous Benign/Malicious windows; Background and mixed-label windows excluded and counted",
  "capture_stats":stats,"capture_count":len(stats),"mixed_windows_excluded":mixed,
  "dataset_archive_sha256":hashlib.sha256(Path(archive).read_bytes()).hexdigest(),
  "pooled_out_of_capture_fixed_threshold_0_5":{"windows":len(y),"accuracy":float(accuracy_score(y,pred)),
   "precision_malicious":float(p[1]),"recall_malicious":float(r[1]),"f1_malicious":float(f[1]),
   "macro_f1":float(np.mean(f)),"fpr":float(fp/max(1,fp+tn)) if tn+fp else None,
   "brier":float(np.mean((np.asarray(scores)-np.asarray(y))**2)),
   "confusion":{"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp)}},
  "pooled_out_of_capture_crossfit_calibrated":{"windows":len(y),"accuracy":float(accuracy_score(y,cal_pred)),
   "precision_malicious":float(p2[1]),"recall_malicious":float(r2[1]),"f1_malicious":float(f2[1]),
   "macro_f1":float(np.mean(f2)),"fpr":float(fp2/max(1,fp2+tn2)) if tn2+fp2 else None,
   "confusion":{"tn":int(tn2),"fp":int(fp2),"fn":int(fn2),"tp":int(tp2)}},
  "crossfit_calibration_diagnostics":{
   "calibrated_capture_folds":sum(f["calibration_status"]=="calibrated" for f in folds),
   "abstained_capture_folds":sum(f["calibration_status"]=="abstain" for f in folds),
   "abstained_windows":sum(f["abstained_windows"] for f in folds),
   "policy":"Fail closed when pooled benign support is insufficient or any independent benign calibration capture exceeds target FPR. Pooled metrics below include abstentions as negative for backward compatibility and must not be interpreted as accepted-decision performance."
  },
  "folds":folds,
  "limitations":["Flow-only benchmark; cannot validate API, IAM, VPN identity, endpoint, q0-q5 or multi-stage state estimation.",
   "Dataset has six correlated captures and rule-derived flow labels; capture holdout is required but does not make it production enterprise traffic.",
   "Background and mixed-label windows are excluded; their counts are reported, not silently relabeled.",
   "Only this external flow subproblem is evaluated; no claim of full M0-M9 effectiveness follows."]
 }
 out=Path(out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(report,indent=2))
 return report

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--archive",default="data/ctu-idseval6-zeek.zip")
 ap.add_argument("--output",default="results/external_ctu_idseval6/report.json")
 ap.add_argument("--window-seconds",type=int,default=1)
 ap.add_argument("--target-fpr",type=float,default=0.01)
 ap.add_argument("--download",action="store_true")
 a=ap.parse_args(); archive=Path(a.archive);archive.parent.mkdir(parents=True,exist_ok=True)
 if a.download and not archive.exists():
  req=urllib.request.Request(URL,headers={"User-Agent":"lab02-research/1.0"})
  with urllib.request.urlopen(req,timeout=180) as response,open(archive,"wb") as dst:
   while True:
    chunk=response.read(1<<20)
    if not chunk:break
    dst.write(chunk)
 report=evaluate(archive,a.output,window_s=a.window_seconds,target_fpr=a.target_fpr)
 print(json.dumps(report,indent=2))
if __name__=="__main__": main()
