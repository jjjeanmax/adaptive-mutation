"""M6 supervised state estimator for q0-q5 plus legacy heuristic adapter."""
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

class SupervisedStateEstimator:
    """Six-state estimator trained on labeled telemetry windows (train split only)."""
    def __init__(self, feature_names, *, random_state=17, C=1.0):
        self.feature_names=tuple(feature_names)
        self.model=make_pipeline(StandardScaler(),LogisticRegression(
            max_iter=3000,class_weight="balanced",C=float(C),random_state=random_state))
        self.fitted_=False
    def _matrix(self, rows):
        if isinstance(rows,np.ndarray):
            x=np.asarray(rows,dtype=float)
        else:
            x=np.asarray([[float(f.get(k,0.0)) for k in self.feature_names] for r,f in rows],dtype=float)
        if x.ndim!=2 or not np.isfinite(x).all():raise ValueError("non-finite or invalid feature matrix")
        return x
    def fit(self, rows):
        y=np.asarray([int(r["state_label"]) for r,f in rows],dtype=int)
        if len(y)<12 or np.any((y<0)|(y>5)):raise ValueError("state labels must be in q0-q5 and contain sufficient rows")
        if set(y.tolist())!=set(range(6)):raise ValueError("training split must contain all six states q0-q5")
        self.model.fit(self._matrix(rows),y);self.fitted_=True;return self
    def predict_proba(self, rows):
        if not self.fitted_:raise RuntimeError("state estimator is not fitted")
        return self.model.predict_proba(self._matrix(rows))
    def predict(self, rows):
        return np.argmax(self.predict_proba(rows),axis=1)

def estimate_state(technique_scores, anomaly_score=0.0, min_evidence=.35):
    """Legacy heuristic adapter retained for compatibility; not used for r07 model fitting."""
    evidence=np.zeros(6,float);matched=[]
    mapping={"active_network_scanning":(1,),"network_service_discovery":(1,3),
      "brute_force":(2,),"password_spraying":(2,),"web_wordlist_scanning":(1,),
      "vulnerability_scanning":(1,2),"exploit_public_facing_application":(2,),
      "account_discovery":(1,3),"remote_system_discovery":(3,),"remote_services":(3,4),
      "data_from_local_system":(5,),"exfiltration_over_c2_channel":(5,),
      "api_enumeration":(1,3),"idor_object_enumeration":(2,3),"application_fuzzing":(1,2)}
    for item in technique_scores:
        behavior=item["behavior"];score=float(item["score"])
        if behavior in mapping and 0<=score<=1:
            matched.append(behavior)
            for q in mapping[behavior]:evidence[q]+=score/len(mapping[behavior])
    evidence[0]=max(0.0,1.0-min(1.0,max(0.0,float(anomaly_score))/max(min_evidence,1e-9)))
    if evidence.sum()<=0:return {"distribution":[0.0]*6,"predicted_state":None,"evidence_behaviors":matched,"status":"insufficient_evidence"}
    p=evidence/evidence.sum();order=np.sort(p);best=int(np.argmax(p))
    return {"distribution":p.tolist(),"predicted_state":best if order[-1]>=min_evidence else None,
      "evidence_behaviors":matched,"status":"estimated" if order[-1]>=min_evidence else "uncertain",
      "top_margin":float(order[-1]-order[-2])}
