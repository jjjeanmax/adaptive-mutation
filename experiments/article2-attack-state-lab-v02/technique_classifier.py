"""M5: multilabel behavior classifier with validation-only per-label FPR calibration.

ATT&CK supplies a taxonomy, not telemetry examples. A local behavior label is
not automatically promoted to an ATT&CK technique.
"""
import json
from pathlib import Path
import numpy as np
from sklearn.multiclass import OneVsRestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

class TechniqueClassifier:
    def __init__(self, feature_names, taxonomy_path=None, threshold=.5, random_state=17):
        self.feature_names=tuple(feature_names); self.threshold=float(threshold); self.random_state=random_state
        path=Path(taxonomy_path) if taxonomy_path else Path(__file__).parent/"config/behavior_taxonomy_r07.json"
        self.taxonomy=json.loads(path.read_text()); self.labels=[m["behavior"] for m in self.taxonomy["mappings"]]
        self.model=None; self.thresholds=np.full(len(self.labels),self.threshold,dtype=float)
        self.calibration=[]

    def _matrix(self, rows):
        return np.asarray([[float(r[n]) for n in self.feature_names] for r in rows],float)

    def fit(self,rows,targets):
        x=self._matrix(rows); y=np.asarray(targets,dtype=int)
        if x.ndim!=2 or y.shape!=(len(x),len(self.labels)) or len(x)<10 or not np.isfinite(x).all() or not np.isin(y,[0,1]).all():
            raise ValueError("invalid multilabel training data")
        if np.any(y.sum(axis=0)==0) or np.any(y.sum(axis=0)==len(y)):
            raise ValueError("each label requires positive and negative examples")
        self.model=OneVsRestClassifier(make_pipeline(StandardScaler(),LogisticRegression(
            max_iter=3000,class_weight="balanced",random_state=self.random_state)))
        self.model.fit(x,y); return self

    def calibrate_thresholds(self,rows,targets,*,max_fpr=.01,min_benign=100):
        """Set a separate threshold for each behavior using benign validation only.

        If the validation support is insufficient, the label is marked
        uncalibrated and fails closed; a global 0.5 threshold is not substituted.
        """
        if self.model is None: raise RuntimeError("classifier is not fitted")
        x=self._matrix(rows); y=np.asarray(targets,dtype=int)
        if y.shape!=(len(x),len(self.labels)) or not np.isfinite(x).all() or not 0<max_fpr<1:
            raise ValueError("invalid validation data or FPR target")
        probs=self.model.predict_proba(x); thresholds=[]; report=[]
        for j,label in enumerate(self.labels):
            benign=probs[y[:,j]==0,j]
            positive=probs[y[:,j]==1,j]
            if len(benign)<min_benign:
                threshold=1.000001
                item={"behavior":label,"calibrated":False,"reason":"insufficient_benign_validation",
                      "benign_support":int(len(benign)),"positive_support":int(len(positive)),
                      "target_fpr":max_fpr,"threshold":threshold}
            else:
                # Inclusive score comparison plus ties can exceed the requested FPR
                # when a quantile lands on a repeated score. Use a strict boundary.
                max_fp=int(np.floor(max_fpr*len(benign)))
                ordered=np.sort(benign)
                boundary=ordered[len(ordered)-max_fp-1]
                threshold=float(np.nextafter(boundary,np.inf))
                val_fpr=float(np.mean(benign>=threshold))
                val_recall=float(np.mean(positive>=threshold)) if len(positive) else None
                item={"behavior":label,"calibrated":True,"benign_support":int(len(benign)),
                      "positive_support":int(len(positive)),"target_fpr":max_fpr,
                      "observed_validation_fpr":val_fpr,"validation_recall":val_recall,
                      "threshold":threshold}
            thresholds.append(threshold); report.append(item)
        self.thresholds=np.asarray(thresholds,float); self.calibration=report
        return report

    def predict_one(self,row):
        if self.model is None: raise RuntimeError("classifier is not fitted")
        p=self.model.predict_proba(self._matrix([row]))[0]; out=[]
        for j,(label,score) in enumerate(zip(self.labels,p)):
            if score>=self.thresholds[j]:
                meta=self.taxonomy["mappings"][j]
                out.append({"behavior":label,"score":float(score),"threshold":float(self.thresholds[j]),
                    "attack_ids":meta.get("attack_ids",[]),"mapping_status":meta.get("mapping_status"),
                    "name":meta["name"]})
        return out
