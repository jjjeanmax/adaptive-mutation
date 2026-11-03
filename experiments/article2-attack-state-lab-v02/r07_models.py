"""P1/P2/P3 fitting, validation thresholding, sequence filter and metrics."""
from collections import defaultdict
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from state_estimator import SupervisedStateEstimator
from sklearn.metrics import confusion_matrix,precision_recall_fscore_support
from r07_features import P1,P2,P3

def X(rows,features): return np.asarray([[float(f.get(k,0)) for k in features] for r,f in rows],dtype=float)
def y_state(rows): return np.asarray([int(r["state_label"]) for r,f in rows],dtype=int)
def fit_state(rows,features):
 return SupervisedStateEstimator(features,random_state=17,C=1.0).fit(rows)
def transition_matrix(rows):
 seq=defaultdict(list); counts=np.ones((6,6),float)
 for r,f in rows:seq[r["family_id"]].append((int(r["window_index"]),int(r["state_label"])))
 for values in seq.values():
  values.sort()
  for (_,a),(_,b) in zip(values,values[1:]):counts[a,b]+=1
 return counts/counts.sum(axis=1,keepdims=True)
def initial_state_distribution(rows,alpha=0.5):
 seq=defaultdict(list)
 for r,f in rows:seq[r["family_id"]].append((int(r["window_index"]),int(r["state_label"])))
 counts=np.full(6,float(alpha))
 for values in seq.values():
  values.sort()
  if values:counts[values[0][1]]+=1.0
 return counts/counts.sum()
def causal_filter(rows,proba,trans,initial=None):
 out=np.zeros_like(proba); groups=defaultdict(list)
 for i,(r,f) in enumerate(rows):groups[r["family_id"]].append(i)
 for family,idx in groups.items():
  idx.sort(key=lambda i:rows[i][0]["window_index"]); prior=(np.asarray(initial,dtype=float).copy() if initial is not None else np.ones(6)/6)
  for i in idx:
   predicted=prior@trans; post=predicted*np.maximum(proba[i],1e-12);post/=post.sum()
   out[i]=post;prior=post
 return out
def choose_threshold(rows,proba,max_fpr=.05):
 truth=(y_state(rows)>0).astype(int);score=1-proba[:,0];best=( -1.0, 1.000001)
 for threshold in np.unique(np.r_[0.0,score,1.0]):
  pred=(score>=threshold).astype(int);tn,fp,fn,tp=confusion_matrix(truth,pred,labels=[0,1]).ravel()
  fpr=fp/max(1,fp+tn);rec=tp/max(1,tp+fn)
  if fpr<=max_fpr and rec>best[0]:best=(rec,float(threshold))
 return best[1]
def evaluate(rows,proba,threshold):
 y=y_state(rows);pred=np.argmax(proba,axis=1);truth=(y>0).astype(int);score=1-proba[:,0]
 bp=(score>=threshold).astype(int);tn,fp,fn,tp=confusion_matrix(truth,bp,labels=[0,1]).ravel()
 p,r,f,s=precision_recall_fscore_support(y,pred,labels=list(range(6)),zero_division=0)
 one=np.eye(6)[y]
 return {"accuracy":float(np.mean(y==pred)),"macro_f1":float(np.mean(f)),
 "per_state":[{"q":i,"precision":float(p[i]),"recall":float(r[i]),"f1":float(f[i]),"support":int(s[i])} for i in range(6)],
 "binary":{"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp),"precision":float(tp/max(1,tp+fp)),
 "recall":float(tp/max(1,tp+fn)),"fpr":float(fp/max(1,fp+tn)),"threshold":float(threshold),
 "brier":float(np.mean((score-truth)**2))},
 "multiclass_brier":float(np.mean(np.sum((proba-one)**2,axis=1)))}
def detection_delay(rows,proba,threshold):
 groups=defaultdict(list)
 for (r,f),p in zip(rows,proba):groups[r["family_id"]].append((int(r["window_index"]),int(r["state_label"]),float(1-p[0])))
 delays=[];missed=0
 for values in groups.values():
  values.sort();starts=[t for t,q,s in values if q>0]
  if not starts:continue
  onset=min(starts);detected=[t for t,q,s in values if t>=onset and s>=threshold]
  if detected:delays.append(min(detected)-onset)
  else:missed+=1
 return {"detected_families":len(delays),"missed_families":missed,
 "median_delay_windows":float(np.median(delays)) if delays else None,
 "mean_delay_windows":float(np.mean(delays)) if delays else None,
 "window_duration_s":1.0,
 "median_delay_s":float(np.median(delays)) if delays else None,
 "mean_delay_s":float(np.mean(delays)) if delays else None}
