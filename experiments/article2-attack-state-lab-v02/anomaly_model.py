"""M4: robust anomaly score against a matched benign profile. Fit only on train data."""
import numpy as np
class RobustAnomalyModel:
    def __init__(self, feature_names, floor=1e-6, threshold=3.5):
        self.feature_names=tuple(feature_names); self.floor=float(floor); self.threshold=float(threshold)
        self.median_=self.scale_=None; self.n_fit_=0
        if not self.feature_names or self.floor<=0 or self.threshold<=0: raise ValueError("invalid settings")
    def fit(self, rows, labels):
        x=np.asarray([[float(r[n]) for n in self.feature_names] for r in rows],float); y=np.asarray(labels)
        if x.ndim!=2 or len(y)!=len(x) or not np.isfinite(x).all(): raise ValueError("invalid training matrix")
        normal=x[y==0]
        if len(normal)<5: raise ValueError("at least five benign training rows required")
        self.median_=np.median(normal,axis=0); mad=np.median(np.abs(normal-self.median_),axis=0)*1.4826
        self.scale_=np.maximum(mad,self.floor); self.n_fit_=len(normal); return self
    def score_one(self,row):
        if self.median_ is None: raise RuntimeError("model is not fitted")
        z=np.abs((np.asarray([float(row[n]) for n in self.feature_names])-self.median_)/self.scale_)
        return {"anomaly_score":float(np.sqrt(np.mean(np.minimum(z,self.threshold*4)**2))),
                "anomalous":bool(np.max(z)>=self.threshold),
                "feature_deviations":{n:float(v) for n,v in zip(self.feature_names,z)},
                "profile_fit_normal_samples":self.n_fit_}
    def score(self,rows): return [self.score_one(r) for r in rows]
