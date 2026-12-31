#!/usr/bin/env python3
"""External capture-held-out flow benchmark on CTU-IDSEVAL-6.

Network-flow-only external stress test. It does NOT evaluate q0-q5, HTTP/API,
identity, endpoint inference, or production-company effectiveness. Labels are
the dataset's high-level rule-derived flow labels.
"""
from __future__ import annotations
import argparse, csv, json, math, shutil, statistics, tempfile, urllib.request, zipfile, hashlib
from collections import Counter, defaultdict
from pathlib import Path
import time
from urllib.error import HTTPError
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support, accuracy_score

URL = "https://zenodo.org/records/21027042/files/zeek.zip?download=1"
# Dataset bytes used by baseline CI run 41784009204. A changed/corrupted cache
# must not silently create a different benchmark under the same protocol name.
EXPECTED_ARCHIVE_SHA256 = "7350b5acfffbfd259266bf2f6ca1c3c7c721d80e59bc58502a8c82334a6f8065"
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
  out.append({"capture":capture,"source_group":flows[0].get("id.orig_h","unknown"),
   "label":int(next(iter(labels))=="Malicious"),"features":x,"flow_count":len(flows)})
 return out,mixed

def verify_archive(archive,expected_sha256=EXPECTED_ARCHIVE_SHA256):
 digest=hashlib.sha256()
 with Path(archive).open("rb") as source:
  for chunk in iter(lambda:source.read(1<<20),b""):digest.update(chunk)
 actual=digest.hexdigest()
 if actual!=expected_sha256:
  raise ValueError(f"CTU-IDSEVAL-6 archive SHA-256 mismatch: expected {expected_sha256}, got {actual}")
 return actual

def ensure_archive(archive,download=False):
 """Verify cached bytes too; publish a new download only after verification."""
 archive=Path(archive)
 if archive.exists():return verify_archive(archive)
 if not download:raise FileNotFoundError(archive)
 archive.parent.mkdir(parents=True,exist_ok=True)
 for attempt in range(3):
  try:
   return _fetch_verified(archive)
  except HTTPError as exc:
   exc.close()
   if exc.code not in (500,502,503,504) or attempt==2:raise
   time.sleep(2**(attempt+1))

def _fetch_verified(archive):
 temporary=None
 try:
  req=urllib.request.Request(URL,headers={"User-Agent":"lab02-research/1.0"})
  with urllib.request.urlopen(req,timeout=180) as response, tempfile.NamedTemporaryFile(
      mode="wb",dir=archive.parent,prefix=archive.name+".",suffix=".part",delete=False) as dst:
   temporary=Path(dst.name)
   for chunk in iter(lambda:response.read(1<<20),b""):dst.write(chunk)
  actual=verify_archive(temporary)
  temporary.replace(archive)
  return actual
 finally:
  if temporary is not None:temporary.unlink(missing_ok=True)

def held_out_fpr_assessment(fp,tn,target_fpr,calibrated=True):
 """Describe test performance without fitting or changing a threshold on test."""
 support=int(fp+tn)
 observed=float(fp/support) if support else None
 target_met=bool(observed<=target_fpr) if observed is not None else None
 status=("insufficient_benign_test_support" if observed is None else
         "uncalibrated" if not calibrated else
         "target_met" if target_met else "target_exceeded")
 return {"target_fpr":target_fpr,"observed_fpr":observed,
         "benign_test_support":support,"false_positives":int(fp),
         "calibrated":bool(calibrated),"target_met":target_met,"status":status,
         "interpretation":"held-out empirical result; no threshold is retuned on test"}

def load_archive(archive,window_s=1):
 samples=[]; capture_stats={}; mixed_total=0
 with zipfile.ZipFile(archive) as z, tempfile.TemporaryDirectory(prefix="lab02-ctu-") as tmpdir:
  names=[n for n in z.namelist() if n.lower().endswith((".log",".zeek",".tsv"))]
  for index,name in enumerate(names):
   if Path(name).name in capture_stats:
    raise ValueError(f"duplicate capture filename in CTU archive: {Path(name).name}")
   tmp=Path(tmpdir)/(str(index)+"_"+Path(name).name)
   with z.open(name) as src,open(tmp,"wb") as dst: shutil.copyfileobj(src,dst,1<<20)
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

def calibrate_benign_threshold(scores,target_fpr=0.01,min_windows=100,group_ids=None,min_group_windows=20):
 scores=np.asarray(scores,dtype=float)
 if scores.ndim!=1 or not np.isfinite(scores).all() or not 0<target_fpr<1:
  raise ValueError("invalid benign calibration scores or target FPR")
 if len(scores)<min_windows:
  return {"threshold":1.000001,"calibrated":False,
          "reason":"insufficient_independent_benign_calibration_windows",
          "support":int(len(scores)),"observed_fpr":None}
 def threshold_for(values):
  values=np.sort(np.asarray(values,dtype=float))
  max_fp=int(np.floor(target_fpr*len(values)))
  return float(np.nextafter(values[len(values)-max_fp-1],np.inf))
 pooled_threshold=threshold_for(scores)
 group_thresholds={}
 if group_ids is not None:
  groups=np.asarray(group_ids,dtype=object)
  if len(groups)!=len(scores): raise ValueError("group_ids length mismatch")
  for group in sorted(set(groups.tolist())):
   selected=scores[groups==group]
   if len(selected)<min_group_windows:
    continue
   group_thresholds[str(group)]=threshold_for(selected)
 if group_ids is not None and len(group_thresholds)<2:
  return {"threshold":1.000001,"calibrated":False,
    "reason":"insufficient_independent_source_groups_for_groupwise_calibration",
    "support":int(len(scores)),"observed_fpr":None,
    "eligible_source_groups":len(group_thresholds)}
 threshold=max([pooled_threshold,*group_thresholds.values()])
 observed=float(np.mean(scores>=threshold))
 group_fpr={name:float(np.mean(scores[np.asarray(group_ids,dtype=object)==name]>=threshold))
            for name in group_thresholds} if group_ids is not None else {}
 return {"threshold":threshold,"calibrated":True,"reason":None,
         "support":int(len(scores)),"observed_fpr":observed,
         "pooled_threshold":pooled_threshold,"per_group_thresholds":group_thresholds,
         "per_group_fpr":group_fpr,"eligible_source_groups":len(group_thresholds),
         "excluded_small_source_groups":len(set(groups.tolist())-set(group_thresholds)) if group_ids is not None else 0,
         "method":("max of pooled and per-source-group empirical thresholds" if group_ids is not None
                   else "pooled empirical threshold")}

def evaluate(archive,out,window_s=1,target_fpr=0.01):
 archive_sha256=verify_archive(archive)
 rows,stats,mixed=load_archive(archive,window_s=window_s)
 captures=sorted(stats)
 benign_captures=[name for name,s in stats.items() if s["benign"]>0]
 benign_rows=[r for r in rows if r["label"]==0]
 malicious_captures=[name for name,s in stats.items() if s["malicious"]>0]
 # Global source-IP grouping across all captures. Capture name and source IP
 # are split metadata only; neither is a model feature.
 groups=sorted({r["source_group"] for r in benign_rows})
 if len(groups)<4: raise RuntimeError("insufficient independent benign source groups across CTU-IDSEVAL-6")
 rng=np.random.default_rng(20261104)
 shuffled=np.asarray(groups,dtype=object);rng.shuffle(shuffled)
 n=len(shuffled); n_train=max(1,int(n*0.5)); n_cal=max(1,int(n*0.25))
 if n_train+n_cal>=n: n_train=max(1,n-2); n_cal=1
 benign_train_groups=set(shuffled[:n_train].tolist())
 calibration_groups=set(shuffled[n_train:n_train+n_cal].tolist())
 benign_test_groups=set(shuffled[n_train+n_cal:].tolist())
 benign_train_rows=[r for r in benign_rows if r["source_group"] in benign_train_groups]
 calibration_rows=[r for r in benign_rows if r["source_group"] in calibration_groups]
 benign_test_rows=[r for r in benign_rows if r["source_group"] in benign_test_groups]
 if len(calibration_rows)<100:
  raise RuntimeError(f"insufficient benign calibration support after source-group split: {len(calibration_rows)} windows from {len(calibration_groups)} groups")
 if len(benign_test_rows)<100:
  raise RuntimeError(f"insufficient independent benign test support after source-group split: {len(benign_test_rows)} windows from {len(benign_test_groups)} groups")
 y_fixed=[];pred_fixed=[];scores_fixed=[]
 y_cal=[];pred_cal=[];scores_cal=[]
 folds=[]
 for held in malicious_captures:
  # All training malicious observations come from other captures. Benign
  # training, calibration and test observations are disjoint by source IP.
  train=[r for r in rows if r["capture"]!=held and r["label"]==1]
  train.extend(benign_train_rows)
  test=[r for r in rows if r["capture"]==held and r["label"]==1]
  test.extend(benign_test_rows)
  if len({r["label"] for r in train})<2 or not test:
   raise RuntimeError(f"invalid train/test fold for {held}")
  xtr=np.asarray([[r["features"][k] for k in FEATURES] for r in train],float)
  ytr=np.asarray([r["label"] for r in train],int)
  xcal=np.asarray([[r["features"][k] for k in FEATURES] for r in calibration_rows],float)
  xte=np.asarray([[r["features"][k] for k in FEATURES] for r in test],float)
  yte=np.asarray([r["label"] for r in test],int)
  model=make_pipeline(StandardScaler(),LogisticRegression(max_iter=3000,class_weight="balanced",C=0.2))
  model.fit(xtr,ytr)
  cal_scores=model.predict_proba(xcal)[:,1]
  calibration=calibrate_benign_threshold(cal_scores,target_fpr,min_windows=100,
   group_ids=[r["source_group"] for r in calibration_rows],min_group_windows=20)
  threshold=calibration["threshold"]
  calibration_fpr=calibration["observed_fpr"]
  calibrated=calibration["calibrated"]
  calibration_support=calibration["support"]
  prob=model.predict_proba(xte)[:,1]
  yp_fixed=(prob>=0.5).astype(int)
  yp_cal=(prob>=threshold).astype(int)
  y_fixed.extend(yte.tolist());pred_fixed.extend(yp_fixed.tolist());scores_fixed.extend(prob.tolist())
  y_cal.extend(yte.tolist());pred_cal.extend(yp_cal.tolist());scores_cal.extend(prob.tolist())
  tn,fp,fn,tp=confusion_matrix(yte,yp_fixed,labels=[0,1]).ravel()
  p,r,f,s=precision_recall_fscore_support(yte,yp_fixed,labels=[0,1],zero_division=0)
  tn2,fp2,fn2,tp2=confusion_matrix(yte,yp_cal,labels=[0,1]).ravel()
  p2,r2,f2,s2=precision_recall_fscore_support(yte,yp_cal,labels=[0,1],zero_division=0)
  folds.append({
   "held_out_capture":held,"windows":len(test),"benign":int((yte==0).sum()),"malicious":int((yte==1).sum()),
   "test_scope":"held-out complete malicious capture plus globally held-out benign source groups",
   "fixed_0_5":{"accuracy":float(accuracy_score(yte,yp_fixed)),"precision_malicious":float(p[1]),
    "recall_malicious":float(r[1]),"f1_malicious":float(f[1]),
    "fpr":float(fp/max(1,fp+tn)) if tn+fp else None,
    "confusion":{"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp)}},
   "benign_calibrated":{"accuracy":float(accuracy_score(yte,yp_cal)),"precision_malicious":float(p2[1]),
    "recall_malicious":float(r2[1]),"f1_malicious":float(f2[1]),
    "fpr":float(fp2/max(1,fp2+tn2)) if tn2+fp2 else None,
    "threshold":threshold,
    "calibration":{"calibration_source_groups":len(calibration_groups),
     "calibration_benign_windows":calibration_support,"target_fpr":target_fpr,
     "calibrated":calibrated,"reason":calibration["reason"],
     "observed_calibration_fpr":calibration_fpr,
     "method":calibration.get("method"),
     "eligible_source_groups":calibration.get("eligible_source_groups",0),
     "excluded_small_source_groups":calibration.get("excluded_small_source_groups",0),
     "per_group_fpr":calibration.get("per_group_fpr",{})},
    "held_out_fpr_assessment":held_out_fpr_assessment(fp2,tn2,target_fpr,calibrated),
    "confusion":{"tn":int(tn2),"fp":int(fp2),"fn":int(fn2),"tp":int(tp2)}}})
 # Add one independent benign-only fold once to avoid multiplying its weight by
 # the number of malicious capture folds.
 benign_test=benign_test_rows
 if benign_test:
  # A separate calibration-only detector fit uses training benign groups and
  # malicious rows from all capture families; test contains unseen benign IPs.
  train=benign_train_rows+[r for r in rows if r["label"]==1]
  xtr=np.asarray([[r["features"][k] for k in FEATURES] for r in train],float)
  ytr=np.asarray([r["label"] for r in train],int)
  xcal=np.asarray([[r["features"][k] for k in FEATURES] for r in calibration_rows],float)
  xte=np.asarray([[r["features"][k] for k in FEATURES] for r in benign_test],float)
  yte=np.zeros(len(benign_test),dtype=int)
  model=make_pipeline(StandardScaler(),LogisticRegression(max_iter=3000,class_weight="balanced",C=0.2))
  model.fit(xtr,ytr)
  cal_scores=model.predict_proba(xcal)[:,1]
  calibration=calibrate_benign_threshold(cal_scores,target_fpr,min_windows=100)
  threshold=calibration["threshold"]; prob=model.predict_proba(xte)[:,1]
  yp_fixed=(prob>=0.5).astype(int); yp_cal=(prob>=threshold).astype(int)
  y_fixed.extend(yte.tolist());pred_fixed.extend(yp_fixed.tolist());scores_fixed.extend(prob.tolist())
  y_cal.extend(yte.tolist());pred_cal.extend(yp_cal.tolist());scores_cal.extend(prob.tolist())
  tn,fp,fn,tp=confusion_matrix(yte,yp_fixed,labels=[0,1]).ravel()
  tn2,fp2,fn2,tp2=confusion_matrix(yte,yp_cal,labels=[0,1]).ravel()
  folds.append({"held_out_capture":"BENIGN_SOURCE_GROUP_HOLDOUT","windows":len(benign_test),
   "benign":len(benign_test),"malicious":0,"test_scope":"independent benign source-IP groups",
   "fixed_0_5":{"accuracy":float(accuracy_score(yte,yp_fixed)),"fpr":float(fp/max(1,fp+tn)),
    "confusion":{"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp)}},
   "benign_calibrated":{"accuracy":float(accuracy_score(yte,yp_cal)),"fpr":float(fp2/max(1,fp2+tn2)),
    "threshold":threshold,"calibration":{"calibration_source_groups":len(calibration_groups),
    "calibration_benign_windows":calibration["support"],"target_fpr":target_fpr,
    "calibrated":calibration["calibrated"],"reason":calibration["reason"],
    "observed_calibration_fpr":calibration["observed_fpr"],
    "method":calibration.get("method")},
    "held_out_fpr_assessment":held_out_fpr_assessment(fp2,tn2,target_fpr,calibration["calibrated"]),
    "confusion":{"tn":int(tn2),"fp":int(fp2),"fn":int(fn2),"tp":int(tp2)}}})
 def pooled(y,pred,scores):
  tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
  p,r,f,s=precision_recall_fscore_support(y,pred,labels=[0,1],zero_division=0)
  return {"windows":len(y),"accuracy":float(accuracy_score(y,pred)),
   "precision_malicious":float(p[1]),"recall_malicious":float(r[1]),"f1_malicious":float(f[1]),
   "macro_f1":float(np.mean(f)),"fpr":float(fp/max(1,fp+tn)) if tn+fp else None,
   "brier":float(np.mean((np.asarray(scores)-np.asarray(y))**2)),
   "confusion":{"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp)}}
 pooled_calibrated=pooled(y_cal,pred_cal,scores_cal)
 all_calibrated=all(f["benign_calibrated"]["calibration"]["calibrated"] for f in folds)
 pooled_assessment=held_out_fpr_assessment(pooled_calibrated["confusion"]["fp"],
   pooled_calibrated["confusion"]["tn"],target_fpr,all_calibrated)
 report={
  "protocol_id":"ctu-idseval6-capture-and-source-group-disjoint-calibration-v6",
  "dataset":"CTU-IDSEVAL-6","dataset_url":"https://zenodo.org/records/21027042",
  "task":"binary malicious-vs-benign network-flow window classification only",
  "window_seconds":window_s,"target_calibration_fpr":target_fpr,
  "grouping":f"source IP + fixed {window_s}-second window; source IP is group key, never a model feature",
  "split":"leave-one-complete-malicious-capture-out; all benign observations split globally by source IP into disjoint train, calibration and test groups",
  "calibration_design":{"source_groups_total":len(groups),
   "training_source_groups":len(benign_train_groups),
   "calibration_source_groups":len(calibration_groups),"test_source_groups":len(benign_test_groups),
   "training_windows":len(benign_train_rows),"calibration_windows":len(calibration_rows),
   "test_windows":len(benign_test_rows),
   "source_group_overlap":len((benign_train_groups & calibration_groups) |
                               (benign_train_groups & benign_test_groups) |
                               (calibration_groups & benign_test_groups))},
  "features":list(FEATURES),"excluded_fields":["source/destination IP","UID","timestamp","capture filename","label","detailedlabel"],
  "labels":"only homogeneous Benign/Malicious windows; Background and mixed-label windows excluded and counted",
  "capture_stats":stats,"capture_count":len(stats),"mixed_windows_excluded":mixed,
  "dataset_archive_sha256":archive_sha256,
  "dataset_archive_expected_sha256":EXPECTED_ARCHIVE_SHA256,
  "dataset_archive_verified":True,
  "pooled_out_of_capture_fixed_threshold_0_5":pooled(y_fixed,pred_fixed,scores_fixed),
  "pooled_out_of_capture_benign_calibrated":pooled_calibrated,
  "held_out_fpr_assessment":pooled_assessment,
  "held_out_fpr_target_met":pooled_assessment["target_met"],
  "evaluation_status":("uncalibrated" if not all_calibrated else
    "held_out_fpr_target_met" if pooled_assessment["target_met"] else "held_out_fpr_target_not_met"),
  "calibration_diagnostics":{"calibration_fpr_by_fold":[f["benign_calibrated"]["calibration"]["observed_calibration_fpr"] for f in folds],
   "max_observed_calibration_fpr":max((f["benign_calibrated"]["calibration"]["observed_calibration_fpr"] or 0.0) for f in folds),
   "uncalibrated_folds":sum(not f["benign_calibrated"]["calibration"]["calibrated"] for f in folds),
   "policy":"All benign source-IP groups are split globally: 50% train, 25% calibration and the remainder test (rounded to whole groups). Fold-specific thresholds use calibration only; disjoint source groups provide benign test observations. This is a single-environment calibration check, not proof of arbitrary enterprise-domain transfer."},
  "folds":folds,
  "limitations":["Flow-only benchmark; cannot validate API, IAM, VPN identity, endpoint, q0-q5 or multi-stage state estimation.",
   "Only one pure benign capture is available; source-group holdout tests unseen sources within that capture, not a new organization or capture domain.",
   "The other captures include capture-specific traffic and rule-derived flow labels; results do not establish production enterprise effectiveness.",
   "Background and mixed-label windows are excluded and counted, not silently relabeled.",
   "The same held-out benign source windows are reused for each independently fitted detector fold; pooled window counts are not independent sample counts. Inspect per-fold and benign-only holdout FPR.",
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
 a=ap.parse_args(); archive=Path(a.archive)
 ensure_archive(archive,download=a.download)
 report=evaluate(archive,a.output,window_s=a.window_seconds,target_fpr=a.target_fpr)
 print(json.dumps(report,indent=2))
if __name__=="__main__": main()
