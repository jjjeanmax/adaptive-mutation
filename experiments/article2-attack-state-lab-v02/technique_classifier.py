"""M5: multilabel technique classifier. ATT&CK supplies taxonomy, not training examples."""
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
        self.taxonomy=json.loads(path.read_text()); self.labels=[m["behavior"] for m in self.taxonomy["mappings"]]; self.model=None
    def fit(self,rows,targets):
        x=np.asarray([[float(r[n]) for n in self.feature_names] for r in rows],float); y=np.asarray(targets,dtype=int)
        if x.ndim!=2 or y.shape!=(len(x),len(self.labels)) or len(x)<10 or not np.isfinite(x).all() or not np.isin(y,[0,1]).all(): raise ValueError("invalid multilabel training data")
        if np.any(y.sum(axis=0)==0) or np.any(y.sum(axis=0)==len(y)): raise ValueError("each label requires positive and negative examples")
        self.model=OneVsRestClassifier(make_pipeline(StandardScaler(),LogisticRegression(max_iter=3000,class_weight="balanced",random_state=self.random_state)))
        self.model.fit(x,y); return self
    def predict_one(self,row):
        if self.model is None: raise RuntimeError("classifier is not fitted")
        p=self.model.predict_proba(np.asarray([[float(row[n]) for n in self.feature_names]],float))[0]; out=[]
        for label,score in zip(self.labels,p):
            if score>=self.threshold:
                meta=next(m for m in self.taxonomy["mappings"] if m["behavior"]==label)
                out.append({"behavior":label,"score":float(score),"attack_ids":meta.get("attack_ids",[]),"mapping_status":meta.get("mapping_status"),"name":meta["name"]})
        return out
